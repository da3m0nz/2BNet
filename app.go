package main

import (
	"bufio"
	"cmp"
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
	"slices"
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
	store     profileStore
	usage     *usageStore
	status    Status
	launchErr error
	starting  bool
	link      net.Conn
	linkUp    chan struct{} // closed while the helper is attached
	tickets   map[string]time.Time
	pending   ssh.PublicKey // host key waiting for the user's approval
	pendingID string        // and the profile it is for
	lastPing  map[string]time.Time
	lastSeen  time.Time
	leak      leakState
	quit      chan struct{}
}

// leakState holds the result of the leak test for one session and exit IP.
type leakState struct {
	key     string
	running bool
	at      time.Time
	checks  []Check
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
		usage:    loadUsage(filepath.Join(dir, "usage.json")),
		lastPing: map[string]time.Time{},
		status:   Status{State: StateIdle, ServerPing: -1, NetPing: -1},
		linkUp:   make(chan struct{}),
		tickets:  map[string]time.Time{},
		lastSeen: time.Now(),
		quit:     make(chan struct{}),
	}
	if a.store, err = loadProfiles(dir); err != nil {
		return err
	}
	if err := writeJSON(a.path("session.json"), a.session); err != nil {
		return err
	}
	if err := writeJSON(a.path("instance.json"), instanceInfo{a.addr, a.key}); err != nil {
		return err
	}
	defer os.Remove(a.path("instance.json"))

	updateExtension()
	go a.acceptHelper(hl)
	srv := &http.Server{Handler: a.routes(), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ui)
	go a.exitWhenUnused()
	go a.saveUsage()
	defer a.flushUsage()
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

func (a *app) saveUsage() {
	for range time.Tick(15 * time.Second) {
		a.flushUsage()
	}
}

func (a *app) flushUsage() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.usage.dirty && writeJSON(a.path("usage.json"), a.usage) == nil {
		a.usage.dirty = false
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
		a.usage.add(s.Profile, s.Session, traffic{s.Up, s.Down}, time.Now())
		a.autoLeakTestLocked()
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

// autoLeakTestLocked runs the leak test once per session and exit IP.
func (a *app) autoLeakTestLocked() {
	if a.status.State != StateConnected || a.status.ExitIP == "" {
		if a.status.State != StateReconnecting {
			a.leak = leakState{}
		}
		return
	}
	if a.leak.key != a.leakKeyLocked() {
		a.startLeakTestLocked()
	}
}

// leakKeyLocked changes when the results may change: with a new session, exit
// IP, or UDP coming on or going off.
func (a *app) leakKeyLocked() string {
	return fmt.Sprint(a.status.Session, a.status.ExitIP, a.status.UDP)
}

func (a *app) startLeakTestLocked() {
	key, exitIP, udp := a.leakKeyLocked(), a.status.ExitIP, a.status.UDP
	if a.leak.running && a.leak.key == key {
		return
	}
	a.leak = leakState{key: key, running: true}
	go func() {
		checks := runLeakTest(context.Background(), exitIP, udp)
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.leak.key != key {
			return
		}
		a.leak.running = false
		// Results from a moment when the tunnel was down say nothing.
		if a.status.State == StateConnected {
			a.leak.checks, a.leak.at = checks, time.Now()
		} else {
			a.leak.key = ""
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
	api("POST /api/profile/delete", a.apiDelete)
	api("POST /api/select", a.apiSelect)
	api("POST /api/leaktest", a.apiLeakTest)
	api("POST /api/connect", a.apiConnect)
	api("POST /api/trust", a.apiTrust)
	api("POST /api/forget-key", a.apiForgetKey)
	api("POST /api/disconnect", a.apiDisconnect)
	api("POST /api/ping", a.apiPing)
	api("POST /api/quit", a.apiQuit)
	api("POST /api/settings", a.apiSettings)
	api("POST /api/extension", a.apiExtension)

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
	profiles := []map[string]any{}
	now := time.Now()
	for _, p := range a.store.Profiles {
		today, month := a.usage.sum(p.ID, now)
		profiles = append(profiles, map[string]any{
			"id": p.ID, "name": p.Name, "host": p.Host, "port": p.Port, "user": p.User, "dns": p.DNS,
			"udp_off": p.UDPOff, "udp_port": cmp.Or(p.UDPPort, udpgwDefaultPort),
			"today": today, "month": month,
		})
	}
	leak := map[string]any{"running": a.leak.running, "checks": a.leak.checks, "at": a.leak.at}
	if a.leak.checks != nil {
		leak["result"] = worst(a.leak.checks)
	}
	return map[string]any{
		"status": s, "version": version, "leak": leak,
		"active": a.store.Active, "profiles": profiles, "settings": a.store.Settings,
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

// inUseLocked tells whether the tunnel or the kill switch depends on a profile.
func (a *app) inUseLocked(id string) bool {
	return a.status.Profile == id && a.status.State != StateIdle && a.status.State != StateBlocked
}

// updateStore changes the profiles in memory only if saving them worked.
func (a *app) updateStore(f func(*profileStore) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	next := a.store.clone()
	if err := f(&next); err != nil {
		return err
	}
	if err := writeJSON(a.path("profiles.json"), next); err != nil {
		return err
	}
	a.store = next
	return nil
}

var errNoProfile = coded(errInput, errors.New("profile"))

func (a *app) apiProfile(r *http.Request) (any, error) {
	var in struct {
		ID       string `json:"id"` // empty: new profile
		Name     string `json:"name"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
		User     string `json:"user"`
		DNS      string `json:"dns"`
		UDPOff   bool   `json:"udp_off"`
		UDPPort  int    `json:"udp_port"`
		Password string `json:"password"` // empty: keep the saved one
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	p := Profile{
		ID: in.ID, Name: strings.TrimSpace(in.Name), Host: strings.TrimSpace(in.Host), Port: in.Port,
		User: strings.TrimSpace(in.User), DNS: strings.TrimSpace(in.DNS),
		UDPOff: in.UDPOff, UDPPort: in.UDPPort,
	}
	if err := validateTarget(p.Host, p.Port); err != nil {
		return nil, err
	}
	if p.User == "" {
		return nil, coded(errInput, errors.New("user"))
	}
	if ip, err := netip.ParseAddr(p.DNS); err != nil || !ip.Is4() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
		return nil, coded(errInput, errors.New("dns"))
	}
	if p.UDPPort < 0 || p.UDPPort > 65535 {
		return nil, coded(errInput, errors.New("udp_port"))
	}
	if p.Name == "" {
		p.Name = p.Host
	}
	if len([]rune(p.Name)) > 60 {
		return nil, coded(errInput, errors.New("name"))
	}
	if p.ID == "" {
		p.ID = newProfileID()
	}
	a.mu.Lock()
	_, exists := a.store.get(p.ID)
	inUse := a.inUseLocked(p.ID)
	a.mu.Unlock()
	if in.ID != "" && !exists {
		return nil, errNoProfile
	}
	if inUse {
		return nil, coded(errBusy, nil)
	}
	if in.Password == "" {
		if _, err := keyring.Get(keyringService, p.ID); err != nil {
			return nil, coded(errInput, errors.New("password"))
		}
	} else if err := keyring.Set(keyringService, p.ID, in.Password); err != nil {
		return nil, coded(errKeychain, err)
	}
	err := a.updateStore(func(s *profileStore) error {
		i := s.index(p.ID)
		if i < 0 {
			s.Profiles = append(s.Profiles, p)
			s.Active = p.ID
			return nil
		}
		if old := s.Profiles[i]; old.Host == p.Host && old.Port == p.Port {
			p.HostKey, p.LastIP = old.HostKey, old.LastIP
		}
		s.Profiles[i] = p
		return nil
	})
	return map[string]string{"id": p.ID}, err
}

func decodeID(r *http.Request) (string, error) {
	var in struct {
		ID string `json:"id"`
	}
	err := decode(r, &in)
	return in.ID, err
}

func (a *app) apiDelete(r *http.Request) (any, error) {
	id, err := decodeID(r)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	inUse := a.inUseLocked(id)
	a.mu.Unlock()
	if inUse {
		return nil, coded(errBusy, nil)
	}
	err = a.updateStore(func(s *profileStore) error {
		i := s.index(id)
		if i < 0 {
			return errNoProfile
		}
		s.Profiles = slices.Delete(s.Profiles, i, i+1)
		if s.Active == id {
			s.Active = ""
			if len(s.Profiles) > 0 {
				s.Active = s.Profiles[0].ID
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	delete(a.usage.Days, id)
	a.usage.dirty = true
	a.mu.Unlock()
	if err := keyring.Delete(keyringService, id); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return nil, coded(errKeychain, err)
	}
	return ok{true}, nil
}

func (a *app) apiSelect(r *http.Request) (any, error) {
	id, err := decodeID(r)
	if err != nil {
		return nil, err
	}
	return ok{true}, a.updateStore(func(s *profileStore) error {
		if s.index(id) < 0 {
			return errNoProfile
		}
		s.Active = id
		return nil
	})
}

// apiConnect connects to the active profile. If another one is connected, the
// helper switches over without ever opening the kill switch.
func (a *app) apiConnect(r *http.Request) (any, error) {
	a.mu.Lock()
	p, found := a.store.get(a.store.Active)
	settings := a.store.Settings
	a.launchErr = nil
	a.mu.Unlock()
	if !found {
		return nil, errNoProfile
	}
	password, err := keyring.Get(keyringService, p.ID)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, coded(errInput, errors.New("password"))
	} else if err != nil {
		return nil, coded(errKeychain, err)
	}
	// While another server is connected this lookup and the key probe below go
	// through its tunnel, so they reveal nothing either.
	rctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	ip, err := resolveServer(rctx, p.Host)
	cancel()
	if err != nil {
		if code, _ := errorCode(err); p.LastIP == "" || code != errUnreachable {
			return nil, err
		}
		ip = netip.MustParseAddr(p.LastIP)
	}
	if p.HostKey == "" {
		k, err := probeHostKey(r.Context(), ip.String(), p.Port)
		if err != nil {
			return nil, err
		}
		a.mu.Lock()
		a.pending, a.pendingID = k, p.ID
		a.mu.Unlock()
		return map[string]any{"trust": map[string]string{"type": k.Type(), "fingerprint": ssh.FingerprintSHA256(k)}}, nil
	}
	if p.LastIP != ip.String() {
		if err := a.updateStore(func(s *profileStore) error {
			if i := s.index(p.ID); i >= 0 {
				s.Profiles[i].LastIP = ip.String()
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	a.withHelper(Command{Type: "connect", Connect: &ConnectParams{
		Profile: p.ID, IP: ip.String(), Port: p.Port, User: p.User,
		Password: password, HostKey: p.HostKey, DNS: p.DNS, UDPPort: p.udpPort(), Settings: settings,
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
	k, id := a.pending, a.pendingID
	a.pending = nil
	a.mu.Unlock()
	if k == nil || ssh.FingerprintSHA256(k) != in.Fingerprint {
		return nil, coded(errHostKey, nil)
	}
	err := a.updateStore(func(s *profileStore) error {
		i := s.index(id)
		if i < 0 || s.Active != id {
			return errNoProfile
		}
		s.Profiles[i].HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return a.apiConnect(r)
}

func (a *app) apiForgetKey(*http.Request) (any, error) {
	return ok{true}, a.updateStore(func(s *profileStore) error {
		i := s.index(s.Active)
		if i < 0 {
			return errNoProfile
		}
		s.Profiles[i].HostKey = ""
		return nil
	})
}

func (a *app) apiLeakTest(*http.Request) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.status.State != StateConnected || a.status.ExitIP == "" {
		return nil, coded(errBusy, errors.New("not connected"))
	}
	a.startLeakTestLocked()
	return ok{true}, nil
}

func (a *app) apiSettings(r *http.Request) (any, error) {
	var s Settings
	err := decode(r, &s)
	if err == nil {
		s.AdAllow, err = cleanDomains(s.AdAllow)
	}
	if err == nil {
		s.Direct, err = cleanDomains(s.Direct)
	}
	if err != nil {
		return nil, err
	}
	if err := a.updateStore(func(st *profileStore) error { st.Settings = s; return nil }); err != nil {
		return nil, err
	}
	a.mu.Lock()
	attached := a.link != nil
	a.mu.Unlock()
	if attached {
		return ok{true}, a.send(Command{Type: "settings", Settings: &s})
	}
	return ok{true}, nil
}

func (a *app) apiExtension(*http.Request) (any, error) {
	dir, err := installExtension()
	return map[string]string{"path": dir}, err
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
	target := net.JoinHostPort(in.Host, strconv.Itoa(in.Port))
	a.mu.Lock()
	wait := pingCooldown - time.Since(a.lastPing[target])
	// With a tunnel up, the way to any other server leads through it, and the
	// number would not be the distance to that server.
	busy := a.status.State != StateIdle
	if wait <= 0 && !busy {
		a.lastPing[target] = time.Now()
	}
	a.mu.Unlock()
	if busy {
		return nil, coded(errBusy, nil)
	}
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
