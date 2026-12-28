package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// dohServers maps a DNS server IP to its DNS-over-HTTPS endpoint. All of these
// have certificates valid for the bare IP, so no bootstrap lookup is needed.
var dohServers = map[string]string{
	"1.1.1.1": "https://1.1.1.1/dns-query",
	"8.8.8.8": "https://8.8.8.8/dns-query",
	"9.9.9.9": "https://9.9.9.9/dns-query",
}

const dnsCacheMax = 4096

type cachedReply struct {
	msg     *dns.Msg
	stored  time.Time
	expires time.Time
}

// tunnelDNS answers every DNS query of the system through the SSH tunnel.
type tunnelDNS struct {
	server string // IP
	doh    string // empty: plain DNS over TCP, still inside the tunnel
	dial   dialFunc
	feat   *features
	http   *http.Client

	mu    sync.Mutex
	cache map[dns.Question]cachedReply
}

func newTunnelDNS(server string, dial dialFunc, feat *features) (*tunnelDNS, error) {
	ip, err := netip.ParseAddr(server)
	if err != nil || !ip.Is4() {
		return nil, coded(errInput, fmt.Errorf("invalid DNS server %q", server))
	}
	return &tunnelDNS{
		server: server,
		doh:    dohServers[server],
		dial:   dial,
		feat:   feat,
		http: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DialContext:         dial,
				ForceAttemptHTTP2:   true,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     60 * time.Second,
			},
		},
		cache: map[dns.Question]cachedReply{},
	}, nil
}

// handle always returns a reply; upstream failures become SERVFAIL.
func (d *tunnelDNS) handle(ctx context.Context, q *dns.Msg) *dns.Msg {
	reply := new(dns.Msg)
	if len(q.Question) != 1 {
		return reply.SetRcode(q, dns.RcodeFormatError)
	}
	question := q.Question[0]
	// The tunnel carries IPv4 only. An empty answer makes programs use IPv4
	// immediately instead of trying IPv6 and waiting for it to fail.
	if question.Qtype == dns.TypeAAAA {
		reply.SetReply(q)
		reply.RecursionAvailable = true
		return reply
	}
	if m := answerDNSCheck(q); m != nil {
		return m
	}
	if d.feat.refuse(question.Name) {
		return reply.SetRcode(q, dns.RcodeNameError)
	}
	direct := d.feat.isDirect(question.Name)
	if direct && (question.Qtype == dns.TypeHTTPS || question.Qtype == dns.TypeSVCB) {
		// These can turn on encryption of the site's name, which hides that
		// the connection belongs to a direct site.
		reply.SetReply(q)
		reply.RecursionAvailable = true
		return reply
	}
	m, err := d.resolve(ctx, q, question)
	if err != nil {
		return reply.SetRcode(q, dns.RcodeServerFailure)
	}
	if d.feat.cloaked(question.Name, m) {
		return reply.SetRcode(q, dns.RcodeNameError)
	}
	if direct {
		d.feat.learn(m)
	}
	return m
}

// resolve asks the cache, then the DNS server.
func (d *tunnelDNS) resolve(ctx context.Context, q *dns.Msg, question dns.Question) (*dns.Msg, error) {
	key := question
	key.Name = strings.ToLower(key.Name)
	if m := d.lookup(key); m != nil {
		m.Id = q.Id
		m.Question = q.Question
		return m, nil
	}
	m, err := d.exchange(ctx, q)
	if err != nil {
		return nil, err
	}
	d.store(key, m)
	m.Id = q.Id
	return m, nil
}

func (d *tunnelDNS) exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out := q.Copy()
	if d.doh == "" {
		conn, err := d.dial(ctx, "tcp", net.JoinHostPort(d.server, "53"))
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		defer context.AfterFunc(ctx, func() { conn.Close() })()
		c := &dns.Conn{Conn: conn}
		if err := c.WriteMsg(out); err != nil {
			return nil, err
		}
		m, err := c.ReadMsg()
		if err == nil && m.Id != out.Id {
			err = errors.New("dns id mismatch")
		}
		return m, err
	}
	out.Id = 0
	b, err := out.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.doh, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "")
	resp, err := d.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh status %d", resp.StatusCode)
	}
	b, err = io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	m := new(dns.Msg)
	return m, m.Unpack(b)
}

func (d *tunnelDNS) lookup(k dns.Question) *dns.Msg {
	d.mu.Lock()
	defer d.mu.Unlock()
	c, ok := d.cache[k]
	if !ok {
		return nil
	}
	now := time.Now()
	if now.After(c.expires) {
		delete(d.cache, k)
		return nil
	}
	m := c.msg.Copy()
	age := uint32(now.Sub(c.stored) / time.Second)
	for _, rr := range m.Answer {
		h := rr.Header()
		h.Ttl -= min(age, h.Ttl)
	}
	return m
}

func (d *tunnelDNS) store(k dns.Question, m *dns.Msg) {
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 || m.Truncated {
		return
	}
	ttl := uint32(3600)
	for _, rr := range m.Answer {
		ttl = min(ttl, rr.Header().Ttl)
	}
	if ttl == 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.cache) >= dnsCacheMax {
		clear(d.cache)
	}
	now := time.Now()
	d.cache[k] = cachedReply{m.Copy(), now, now.Add(time.Duration(ttl) * time.Second)}
}

// handleUDP returns the packed reply, truncated to what the client accepts.
func (d *tunnelDNS) handleUDP(ctx context.Context, payload []byte) []byte {
	q := new(dns.Msg)
	if q.Unpack(payload) != nil || q.Response {
		return nil
	}
	size := dns.MinMsgSize
	if o := q.IsEdns0(); o != nil {
		size = max(size, int(o.UDPSize()))
	}
	m := d.handle(ctx, q)
	m.Truncate(size)
	b, err := m.Pack()
	if err != nil {
		return nil
	}
	return b
}

// serveTCP answers queries on an intercepted TCP port 53 connection.
func (d *tunnelDNS) serveTCP(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	c := &dns.Conn{Conn: conn}
	for {
		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		q, err := c.ReadMsg()
		if err != nil {
			return
		}
		if c.WriteMsg(d.handle(ctx, q)) != nil {
			return
		}
	}
}
