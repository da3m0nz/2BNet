package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/idna"
)

// Settings apply to every server and can change while connected.
type Settings struct {
	AdBlock  bool     `json:"ad_block"`
	AdAllow  []string `json:"ad_allow"` // never blocked
	DirectOn bool     `json:"direct_on"`
	Direct   []string `json:"direct"` // reached without the tunnel
}

// domainSet matches a domain and everything below it.
type domainSet map[string]struct{}

func newDomainSet(names []string) domainSet {
	s := make(domainSet, len(names))
	for _, n := range names {
		s[n] = struct{}{}
	}
	return s
}

func (s domainSet) match(name string) bool {
	if len(s) == 0 {
		return false
	}
	for name = strings.ToLower(strings.TrimSuffix(name, ".")); name != ""; {
		if _, ok := s[name]; ok {
			return true
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return false
}

const maxDomains = 1000

var labelsRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$`)

// cleanDomains accepts what people paste: URLs, "*.example.com", ".ir" and
// names in other scripts.
func cleanDomains(in []string) ([]string, error) {
	out := []string{}
	for _, raw := range in {
		d := strings.TrimSpace(raw)
		if d == "" {
			continue
		}
		if _, rest, ok := strings.Cut(d, "://"); ok {
			d = rest
		}
		if i := strings.IndexAny(d, "/?#"); i >= 0 {
			d = d[:i]
		}
		if h, _, err := net.SplitHostPort(d); err == nil {
			d = h
		}
		d = strings.Trim(strings.TrimPrefix(d, "*"), ".")
		d, err := idna.Lookup.ToASCII(d)
		if err != nil || len(d) > 253 || !labelsRe.MatchString(d) || net.ParseIP(d) != nil {
			return nil, coded(errDomain, errors.New(raw))
		}
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	if len(out) > maxDomains {
		return nil, coded(errDomain, fmt.Errorf("%d", len(out)))
	}
	return out, nil
}

// Browsers switch to encrypted DNS by themselves when they recognise the
// system's DNS server. That still goes through the tunnel, but past our
// resolver. Failing these names makes them use the system's DNS again.
var dohNames = newDomainSet([]string{
	"use-application-dns.net", // documented switch for Firefox
	"mask.icloud.com", "mask-h2.icloud.com",
	"cloudflare-dns.com", "dns.google", "dns.google.com", "quad9.net", "doh.opendns.com",
	"dns.nextdns.io", "doh.cleanbrowsing.org", "dns.adguard.com", "adguard-dns.com",
})

// Chrome knows these DNS-over-HTTPS addresses without asking. 1.1.1.1 itself
// is not one of them, and our own IP check uses it.
var dohAddrs = map[string]bool{
	"162.159.61.3": true, "172.64.41.3": true, "8.8.8.8": true, "8.8.4.4": true,
	"9.9.9.9": true, "149.112.112.112": true,
}

// features holds the live state of ad blocking and direct sites in the helper.
type features struct {
	mu       sync.RWMutex
	set      Settings
	adAllow  domainSet
	direct   domainSet
	blocked  domainSet // the downloaded list, nil until it is there
	directIP map[netip.Addr]bool

	hits atomic.Uint64
	wake chan struct{}
}

func newFeatures() *features {
	return &features{directIP: map[netip.Addr]bool{}, wake: make(chan struct{}, 1)}
}

func (f *features) apply(s Settings) {
	direct := domainSet(nil)
	if s.DirectOn {
		direct = newDomainSet(s.Direct)
	}
	f.mu.Lock()
	if !maps.Equal(direct, f.direct) && len(f.directIP) > 0 {
		// Close the firewall again. Sites that stay are learned anew.
		clear(f.directIP)
		directClear()
	}
	f.set, f.adAllow, f.direct = s, newDomainSet(s.AdAllow), direct
	f.mu.Unlock()
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// newSession forgets everything that belongs to the previous firewall rules.
func (f *features) newSession() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.directIP)
	f.hits.Store(0)
}

func (f *features) rules() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.blocked)
}

// refuse tells whether a name must not resolve.
func (f *features) refuse(name string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if (f.set.AdBlock || len(f.direct) > 0) && dohNames.match(name) {
		return true
	}
	if !f.adLocked(name) {
		return false
	}
	f.hits.Add(1)
	return true
}

func (f *features) adLocked(name string) bool {
	return f.set.AdBlock && f.blocked.match(name) && !f.adAllow.match(name) && !f.direct.match(name)
}

// cloaked finds trackers that hide behind an alias of the site's own domain.
func (f *features) cloaked(name string, m *dns.Msg) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if !f.set.AdBlock || f.adAllow.match(name) || f.direct.match(name) {
		return false
	}
	for _, rr := range m.Answer {
		if c, ok := rr.(*dns.CNAME); ok && f.adLocked(c.Target) {
			f.hits.Add(1)
			return true
		}
	}
	return false
}

func (f *features) refuseAddr(dst netip.AddrPort) bool {
	if dst.Port() != 443 && dst.Port() != 853 {
		return false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	if !f.set.AdBlock && len(f.direct) == 0 {
		return false
	}
	return dst.Port() == 853 || dohAddrs[dst.Addr().Unmap().String()]
}

func (f *features) isDirect(name string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.direct.match(name)
}

// learn remembers the addresses of a direct site and opens the firewall for
// them, for this process only. Many sites share addresses, so an address alone
// never sends a connection past the tunnel; see directName.
func (f *features) learn(m *dns.Msg) {
	for _, rr := range m.Answer {
		a, ok := rr.(*dns.A)
		if !ok {
			continue
		}
		ip, _ := netip.AddrFromSlice(a.A.To4())
		if !ip.IsGlobalUnicast() || ip.IsPrivate() {
			continue
		}
		f.mu.Lock()
		// If it cannot be learned it goes through the tunnel, which is safe.
		if len(f.direct) > 0 && !f.directIP[ip] && len(f.directIP) < 4096 && directAllow(ip) == nil {
			f.directIP[ip] = true
		}
		f.mu.Unlock()
	}
}

func (f *features) maybeDirect(ip netip.Addr) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.direct) > 0 && f.directIP[ip.Unmap()]
}

// ---- the site's name inside a connection ----

const (
	sniffMax     = 32 << 10
	sniffTimeout = 500 * time.Millisecond
)

// sniffName reads the start of a connection and returns the site's name from
// the TLS or HTTP request, with everything read. It returns "" if there is none.
func sniffName(conn net.Conn) (name string, head []byte) {
	conn.SetReadDeadline(time.Now().Add(sniffTimeout))
	defer conn.SetReadDeadline(time.Time{})
	var seen bytes.Buffer
	r := bufio.NewReader(io.TeeReader(io.LimitReader(conn, sniffMax), &seen))
	first, err := r.Peek(1)
	if err != nil {
		return "", seen.Bytes()
	}
	if first[0] == 0x16 { // TLS handshake
		tls.Server(sniffConn{r}, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			name = h.ServerName
			return nil, io.EOF
		}}).Handshake()
	} else if first[0] >= 'A' && first[0] <= 'Z' {
		if req, err := http.ReadRequest(r); err == nil {
			name = req.Host
			if h, _, err := net.SplitHostPort(name); err == nil {
				name = h
			}
		}
	}
	return name, seen.Bytes()
}

// sniffConn lets crypto/tls read a ClientHello and answers nothing.
type sniffConn struct{ io.Reader }

func (sniffConn) Write([]byte) (int, error)        { return 0, io.ErrClosedPipe }
func (sniffConn) Close() error                     { return nil }
func (sniffConn) LocalAddr() net.Addr              { return nil }
func (sniffConn) RemoteAddr() net.Addr             { return nil }
func (sniffConn) SetDeadline(time.Time) error      { return nil }
func (sniffConn) SetReadDeadline(time.Time) error  { return nil }
func (sniffConn) SetWriteDeadline(time.Time) error { return nil }

// ---- the ad list ----

// HaGeZi's "light" list is made not to break sites.
var blocklistURL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt"

const (
	blocklistMax    = 32 << 20
	blocklistMaxAge = 24 * time.Hour
)

func blocklistFile() string { return filepath.Join(systemStateDir, "blocklist.txt") }

func parseBlocklist(b []byte) domainSet {
	s := domainSet{}
	for line := range strings.Lines(string(b)) {
		line = strings.ToLower(strings.TrimSpace(line))
		// A bare top-level domain would block far too much.
		if line == "" || line[0] == '#' || !strings.Contains(line, ".") || !labelsRe.MatchString(line) {
			continue
		}
		s[strings.Clone(line)] = struct{}{}
	}
	return s
}

// keepBlocklist loads the list when ad blocking is on and renews it daily. The
// download goes through the tunnel.
func (f *features) keepBlocklist(ctx context.Context, dial dialFunc) {
	client := &http.Client{Timeout: 3 * time.Minute, Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true}}
	var stored time.Time
	for ctx.Err() == nil {
		f.mu.RLock()
		on, have := f.set.AdBlock, f.blocked != nil
		f.mu.RUnlock()
		wait := time.Hour
		if on {
			if fi, err := os.Stat(blocklistFile()); err == nil {
				stored = fi.ModTime()
				if !have {
					if b, err := os.ReadFile(blocklistFile()); err == nil {
						f.setBlocklist(parseBlocklist(b))
					}
				}
			}
			if age := time.Since(stored); age > blocklistMaxAge || age < 0 || f.rules() == 0 {
				if err := f.downloadBlocklist(ctx, client); err != nil {
					wait = 20 * time.Second
				}
			}
		}
		select {
		case <-ctx.Done():
		case <-f.wake:
		case <-time.After(wait):
		}
	}
}

func (f *features) setBlocklist(s domainSet) {
	if len(s) == 0 {
		return
	}
	f.mu.Lock()
	f.blocked = s
	f.mu.Unlock()
}

func (f *features) downloadBlocklist(ctx context.Context, client *http.Client) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, blocklistURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("blocklist status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, blocklistMax))
	if err != nil {
		return err
	}
	s := parseBlocklist(b)
	if len(s) == 0 {
		return errors.New("blocklist is empty")
	}
	f.setBlocklist(s)
	tmp := blocklistFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, blocklistFile())
}
