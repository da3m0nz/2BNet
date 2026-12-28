package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zalando/go-keyring"
	"golang.org/x/crypto/ssh"
)

//go:embed ui
var uiFiles embed.FS

const (
	keyringService = "2BNet"
	cookieName     = "bnet_ui"
	pingCooldown   = 5 * time.Second // keeps sshd's connection penalties away
	idleExit       = 3 * time.Minute
)

// Profile is stored on disk. The password never is; it lives in the keychain.
type Profile struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	DNS     string `json:"dns"`
	HostKey string `json:"host_key,omitempty"`
}

func (p *Profile) account() string { return fmt.Sprintf("%s@%s:%d", p.User, p.Host, p.Port) }

type instanceInfo struct {
	Addr string `json:"addr"`
	Key  string `json:"key"`
}

type app struct {
	dir     string
	addr    string // UI listen address
	key     string // lets a second launch reach this instance
	cookie  string
	session Session

	mu        sync.Mutex
	profile   Profile
	status    Status
	launchErr error
	starting  bool
	link      net.Conn
	linkUp    chan struct{} // closed while the helper is attached
	tickets   map[string]time.Time
	pending   ssh.PublicKey // host key waiting for the user's approval
	lastPing  time.Time
	lastSeen  time.Time
	verified  string // "", "ok" or "fail": does the system itself use the tunnel
	verifyFor string
	quit      chan struct{}
}

func runApp() error {
	dir, err := configDir()
	if err != nil {
		return err
	}
	if wakeRunning(filepath.Join(dir, "instance.json")) {
		return nil
	}
	ui, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	hl, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	a := &app{
		dir: dir, addr: ui.Addr().String(), key: rand.Text(), cookie: rand.Text(),
		session:  Session{hl.Addr().String(), rand.Text(), rand.Text()},
		profile:  Profile{Port: 22, DNS: "1.1.1.1"},
		status:   Status{State: StateIdle, ServerPing: -1, NetPing: -1},
		linkUp:   make(chan struct{}),
		tickets:  map[string]time.Time{},
		lastSeen: time.Now(),
		quit:     make(chan struct{}),
	}
	if b, err := os.ReadFile(a.path("profile.json")); err == nil {
		if err := json.Unmarshal(b, &a.profile); err != nil {
			return fmt.Errorf("profile.json: %w", err)
		}
	}
	if err := writeJSON(a.path("session.json"), a.session); err != nil {
		return err
	}
	if err := writeJSON(a.path("instance.json"), instanceInfo{a.addr, a.key}); err != nil {
		return err
	}
	defer os.Remove(a.path("instance.json"))

	go a.acceptHelper(hl)
	srv := &http.Server{Handler: a.routes(), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ui)
	go a.exitWhenUnused()
	if err := openUI(a.launchURL()); err != nil {
		return err
	}
	<-a.quit
	time.Sleep(300 * time.Millisecond) // lets the last response reach the page
	return nil
}

func (a *app) path(name string) string { return filepath.Join(a.dir, name) }

// wakeRunning asks an already running instance to show its window.
func wakeRunning(file string) bool {
	b, err := os.ReadFile(file)
	if err != nil {
		return false
	}
	var i instanceInfo
	if json.Unmarshal(b, &i) != nil {
		return false
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+i.Addr+"/wake", nil)
	if err != nil {
		return false
	}
	req.Header.Set("X-Key", i.Key)
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusNoContent
}

// launchURL carries a one-time ticket, because a URL on a command line is
// visible to other processes. The page trades it for a cookie.
func (a *app) launchURL() string {
	t := rand.Text()
	a.mu.Lock()
	a.tickets[t] = time.Now().Add(time.Minute)
	a.mu.Unlock()
	return "http://" + a.addr + "/?t=" + t
}

func (a *app) exitWhenUnused() {
	for range time.Tick(10 * time.Second) {
		a.mu.Lock()
		unused := time.Since(a.lastSeen) > idleExit && a.status.State == StateIdle && !a.starting
		a.mu.Unlock()
		if unused {
			a.shutdown()
			return
		}
	}
}

func (a *app) shutdown() {
	a.mu.Lock()
	defer a.mu.Unlock()
	select {
	case <-a.quit:
	default:
		close(a.quit)
	}
}

// ---- helper link ----

func (a *app) acceptHelper(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go a.serveHelper(conn)
	}
}

func (a *app) serveHelper(conn net.Conn) {
	defer conn.Close()
	dec := json.NewDecoder(bufio.NewReader(conn))
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	var h hello
	if dec.Decode(&h) != nil || !sameToken(h.Token, a.session.HelperToken) {
		return
	}
	if json.NewEncoder(conn).Encode(hello{a.session.AppToken}) != nil {
		return
	}
	conn.SetDeadline(time.Time{})
	first := true
	for {
		var s Status
		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		if dec.Decode(&s) != nil {
			break
		}
		a.mu.Lock()
		if first {
			if a.link != nil {
				a.mu.Unlock()
				return // one helper at a time
			}
			a.link = conn
			close(a.linkUp)
			first = false
		}
		a.status = s
		a.verifyLocked()
		a.mu.Unlock()
	}
	if first {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.link = nil
	a.linkUp = make(chan struct{})
	a.status = Status{State: StateIdle, ServerPing: -1, NetPing: -1}
}

func (a *app) send(cmd Command) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.link == nil {
		return errors.New("helper is not running")
	}
	return json.NewEncoder(a.link).Encode(cmd)
}

// withHelper starts the helper if needed, then sends cmd in the background.
func (a *app) withHelper(cmd Command) {
	a.mu.Lock()
	if a.starting {
		a.mu.Unlock()
		return
	}
	a.starting, a.launchErr = true, nil
	up, attached := a.linkUp, a.link != nil
	a.mu.Unlock()
	go func() {
		err := func() error {
			if !attached {
				if err := launchHelper(a.path("session.json")); err != nil {
					return coded(errAdmin, err)
				}
				select {
				case <-up:
				case <-time.After(30 * time.Second):
					return coded(errAdmin, errors.New("helper did not start"))
				}
			}
			return a.send(cmd)
		}()
		if err == nil {
			time.Sleep(700 * time.Millisecond) // one status round, so the UI does not flicker
		}
		a.mu.Lock()
		a.starting, a.launchErr = false, err
		a.mu.Unlock()
	}()
}

// verifyLocked compares the public IP that an ordinary program sees with the
// one seen from inside the SSH connection.
func (a *app) verifyLocked() {
	if a.status.State != StateConnected || a.status.ExitIP == "" {
		a.verified, a.verifyFor = "", ""
		return
	}
	if a.verifyFor == a.status.ExitIP {
		return
	}
	want := a.status.ExitIP
	a.verifyFor, a.verified = want, ""
	go func() {
		result := "fail"
		for range 3 {
			ip, _, err := publicIP(context.Background(), (&net.Dialer{}).DialContext)
			if err == nil {
				if ip == want {
					result = "ok"
				}
				break
			}
			time.Sleep(2 * time.Second)
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.verifyFor == want {
			a.verified = result
		}
	}()
}

// ---- HTTP ----

func (a *app) routes() http.Handler {
	static, _ := fs.Sub(uiFiles, "ui")
	mime.AddExtensionType(".js", "text/javascript") // the Windows registry may disagree
	files := http.FileServerFS(static)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /wake", func(w http.ResponseWriter, r *http.Request) {
		if !sameToken(r.Header.Get("X-Key"), a.key) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if err := openUI(a.launchURL()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if t := r.URL.Query().Get("t"); t != "" {
			a.mu.Lock()
			exp, ok := a.tickets[t]
			delete(a.tickets, t)
			a.mu.Unlock()
			if ok && time.Now().Before(exp) {
				http.SetCookie(w, &http.Cookie{Name: cookieName, Value: a.cookie, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			}
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		files.ServeHTTP(w, r)
	})
	mux.Handle("GET /", files)

	api := func(pattern string, f func(r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			c, err := r.Cookie(cookieName)
			if err != nil || !sameToken(c.Value, a.cookie) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			v, err := f(r)
			w.Header().Set("Content-Type", "application/json")
			if err != nil {
				code, detail := errorCode(err)
				w.WriteHeader(http.StatusUnprocessableEntity)
				v = map[string]string{"error": code, "detail": detail}
			}
			json.NewEncoder(w).Encode(v)
		})
	}
	api("GET /api/state", a.apiState)
	api("POST /api/profile", a.apiProfile)
	api("POST /api/connect", a.apiConnect)
	api("POST /api/trust", a.apiTrust)
	api("POST /api/forget-key", a.apiForgetKey)
	api("POST /api/disconnect", a.apiDisconnect)
	api("POST /api/ping", a.apiPing)
	api("POST /api/quit", a.apiQuit)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Host blocks DNS rebinding, Origin blocks other local pages.
		if o := r.Header.Get("Origin"); r.Host != a.addr || (o != "" && o != "http://"+a.addr) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

type ok struct {
	OK bool `json:"ok"`
}

func (a *app) apiState(*http.Request) (any, error) {
	locked := isLocked()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastSeen = time.Now()
	s := a.status
	switch {
	case a.starting && s.State == StateIdle:
		s.State, s.Error, s.Detail = StateConnecting, "", ""
	case a.link == nil:
		if locked {
			s.State = StateBlocked
		}
		if a.launchErr != nil {
			s.Error, s.Detail = errorCode(a.launchErr)
		}
	}
	return map[string]any{
		"status":   s,
		"verified": a.verified,
		"version":  version,
		"profile": map[string]any{
			"host": a.profile.Host, "port": a.profile.Port, "user": a.profile.User,
			"dns": a.profile.DNS, "trusted": a.profile.HostKey != "",
		},
	}, nil
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

func validateTarget(host string, port int) error {
	if ip, err := netip.ParseAddr(host); err == nil && !ip.Is4() {
		return coded(errInput, errors.New("host"))
	} else if err != nil && !hostRe.MatchString(host) {
		return coded(errInput, errors.New("host"))
	}
	if port < 1 || port > 65535 {
		return coded(errInput, errors.New("port"))
	}
	return nil
}

func decode(r *http.Request, v any) error {
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(v); err != nil {
		return coded(errInput, err)
	}
	return nil
}

func (a *app) apiProfile(r *http.Request) (any, error) {
	var in struct {
		Profile
		Password string `json:"password"` // empty: keep the saved one
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	p := Profile{Host: strings.TrimSpace(in.Host), Port: in.Port, User: strings.TrimSpace(in.User), DNS: strings.TrimSpace(in.DNS)}
	if err := validateTarget(p.Host, p.Port); err != nil {
		return nil, err
	}
	if p.User == "" {
		return nil, coded(errInput, errors.New("user"))
	}
	if ip, err := netip.ParseAddr(p.DNS); err != nil || !ip.Is4() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
		return nil, coded(errInput, errors.New("dns"))
	}
	a.mu.Lock()
	old := a.profile
	a.mu.Unlock()
	if in.Password == "" {
		if _, err := keyring.Get(keyringService, p.account()); err != nil {
			return nil, coded(errInput, errors.New("password"))
		}
	} else if err := keyring.Set(keyringService, p.account(), in.Password); err != nil {
		return nil, coded(errKeychain, err)
	}
	if old.Host == p.Host && old.Port == p.Port {
		p.HostKey = old.HostKey
	}
	if err := a.saveProfile(p); err != nil {
		return nil, err
	}
	if old.Host != "" && old.account() != p.account() {
		keyring.Delete(keyringService, old.account())
	}
	return ok{true}, nil
}

func (a *app) saveProfile(p Profile) error {
	if err := writeJSON(a.path("profile.json"), p); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.profile = p
	return nil
}

func (a *app) apiConnect(r *http.Request) (any, error) {
	a.mu.Lock()
	p := a.profile
	a.launchErr = nil
	a.mu.Unlock()
	if p.Host == "" {
		return nil, coded(errInput, errors.New("host"))
	}
	password, err := keyring.Get(keyringService, p.account())
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, coded(errInput, errors.New("password"))
	} else if err != nil {
		return nil, coded(errKeychain, err)
	}
	if p.HostKey == "" {
		k, err := probeHostKey(r.Context(), p.Host, p.Port)
		if err != nil {
			return nil, err
		}
		a.mu.Lock()
		a.pending = k
		a.mu.Unlock()
		return map[string]any{"trust": map[string]string{"type": k.Type(), "fingerprint": ssh.FingerprintSHA256(k)}}, nil
	}
	a.withHelper(Command{Type: "connect", Connect: &ConnectParams{
		Host: p.Host, Port: p.Port, User: p.User, Password: password, HostKey: p.HostKey, DNS: p.DNS,
	}})
	return ok{true}, nil
}

func (a *app) apiTrust(r *http.Request) (any, error) {
	var in struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	a.mu.Lock()
	k, p := a.pending, a.profile
	a.pending = nil
	a.mu.Unlock()
	if k == nil || ssh.FingerprintSHA256(k) != in.Fingerprint {
		return nil, coded(errHostKey, nil)
	}
	p.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	if err := a.saveProfile(p); err != nil {
		return nil, err
	}
	return a.apiConnect(r)
}

func (a *app) apiForgetKey(*http.Request) (any, error) {
	a.mu.Lock()
	p := a.profile
	a.mu.Unlock()
	p.HostKey = ""
	return ok{true}, a.saveProfile(p)
}

func (a *app) apiDisconnect(*http.Request) (any, error) {
	a.mu.Lock()
	attached := a.link != nil
	a.mu.Unlock()
	if attached {
		// Direct, so that it also cancels a connection attempt in progress.
		return ok{true}, a.send(Command{Type: "disconnect"})
	}
	if isLocked() {
		a.withHelper(Command{Type: "disconnect"})
	}
	return ok{true}, nil
}

func (a *app) apiPing(r *http.Request) (any, error) {
	var in struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	in.Host = strings.TrimSpace(in.Host)
	if err := validateTarget(in.Host, in.Port); err != nil {
		return nil, err
	}
	a.mu.Lock()
	wait := pingCooldown - time.Since(a.lastPing)
	if wait <= 0 {
		a.lastPing = time.Now()
	}
	a.mu.Unlock()
	if wait > 0 {
		return nil, coded("cooldown", errors.New(strconv.Itoa(int(wait/time.Second)+1)))
	}
	return tcpPing(r.Context(), in.Host, in.Port, 3)
}

func (a *app) apiQuit(*http.Request) (any, error) {
	a.mu.Lock()
	attached := a.link != nil
	a.mu.Unlock()
	if attached {
		if err := a.send(Command{Type: "quit"}); err != nil {
			return nil, err
		}
		// The helper hangs up once the network is back to normal.
		for range 100 {
			time.Sleep(100 * time.Millisecond)
			a.mu.Lock()
			gone := a.link == nil
			a.mu.Unlock()
			if gone {
				a.shutdown()
				return ok{true}, nil
			}
		}
		return nil, coded(errFirewall, errors.New("helper did not finish"))
	}
	a.shutdown()
	return ok{true}, nil
}
