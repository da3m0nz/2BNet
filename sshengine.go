package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	sshDialTimeout    = 15 * time.Second
	keepaliveInterval = 5 * time.Second
	keepaliveTimeout  = 15 * time.Second
)

var errKeyMismatch = errors.New("server host key does not match the saved one")
var errProbeDone = errors.New("probe done")

// resolveServer returns the IPv4 address of the server. It must run before the
// tunnel is up, and the result is kept for the whole connection.
func resolveServer(ctx context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip = ip.Unmap(); !ip.Is4() {
			return ip, coded(errInput, errors.New("only IPv4 servers are supported"))
		}
		return ip, nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return netip.Addr{}, coded(errUnreachable, err)
	}
	return ips[0].Unmap(), nil
}

// probeHostKey fetches the server's host key without sending any credentials.
func probeHostKey(ctx context.Context, host string, port int) (ssh.PublicKey, error) {
	ip, err := resolveServer(ctx, host)
	if err != nil {
		return nil, err
	}
	var got ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User: "probe",
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			got = k
			return errProbeDone
		},
	}
	c, err := handshake(ctx, netip.AddrPortFrom(ip, uint16(port)), cfg)
	if c != nil {
		c.Close()
	}
	if got != nil {
		return got, nil
	}
	return nil, coded(errUnreachable, err)
}

func handshake(ctx context.Context, addr netip.AddrPort, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	ctx, cancel := context.WithTimeout(ctx, sshDialTimeout)
	defer cancel()
	conn, err := (&net.Dialer{KeepAlive: 15 * time.Second}).DialContext(ctx, "tcp4", addr.String())
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	c, chans, reqs, err := ssh.NewClientConn(conn, addr.String(), cfg)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func dialSSH(ctx context.Context, addr netip.AddrPort, p *ConnectParams) (*ssh.Client, error) {
	pinned, _, _, _, err := ssh.ParseAuthorizedKey([]byte(p.HostKey))
	if err != nil {
		return nil, coded(errHostKey, err)
	}
	algos := []string{pinned.Type()}
	if pinned.Type() == ssh.KeyAlgoRSA {
		algos = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	mismatch, authStarted := false, false
	cfg := &ssh.ClientConfig{
		User: p.User,
		Auth: []ssh.AuthMethod{
			ssh.Password(p.Password),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					if !echos[i] {
						answers[i] = p.Password
					}
				}
				return answers, nil
			}),
		},
		HostKeyAlgorithms: algos,
		// Runs before authentication, so a wrong server never sees the password.
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			if !bytes.Equal(k.Marshal(), pinned.Marshal()) {
				mismatch = true
				return errKeyMismatch
			}
			authStarted = true
			return nil
		},
	}
	c, err := handshake(ctx, addr, cfg)
	switch {
	case err == nil:
		return c, nil
	case mismatch, strings.Contains(err.Error(), "no common algorithm for host key"):
		return nil, coded(errHostKey, err)
	case authStarted && isAuthFailure(err):
		return nil, coded(errAuth, err)
	}
	return nil, coded(errUnreachable, err)
}

// isAuthFailure recognises a refused login. x/crypto has no typed error for it.
func isAuthFailure(err error) bool {
	for _, s := range []string{
		"unable to authenticate",
		"unexpected message type 51", // USERAUTH_FAILURE straight after offering keyboard-interactive
		"Too many authentication failures",
	} {
		if strings.Contains(err.Error(), s) {
			return true
		}
	}
	return false
}

// sshPool hands out the current SSH client. While the tunnel is reconnecting,
// callers wait briefly for the next client instead of failing at once.
type sshPool struct {
	mu     sync.Mutex
	client *ssh.Client
	ready  chan struct{} // closed when client is set
}

func newSSHPool() *sshPool { return &sshPool{ready: make(chan struct{})} }

func (p *sshPool) set(c *ssh.Client) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.client == nil && c != nil {
		close(p.ready)
	} else if p.client != nil && c == nil {
		p.ready = make(chan struct{})
	}
	p.client = c
}

func (p *sshPool) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	p.mu.Lock()
	ready := p.ready
	p.mu.Unlock()
	select {
	case <-ready:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	p.mu.Lock()
	c := p.client
	p.mu.Unlock()
	if c == nil {
		return nil, net.ErrClosed
	}
	return c.DialContext(ctx, "tcp", addr)
}

// sshRTT measures one round trip over the live SSH connection.
func sshRTT(c *ssh.Client) (time.Duration, error) {
	start := time.Now()
	done := make(chan error, 1)
	go func() {
		_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
		done <- err
	}()
	select {
	case err := <-done:
		return time.Since(start), err
	case <-time.After(keepaliveTimeout):
		return 0, errors.New("keepalive timeout")
	}
}

type PingResult struct {
	Sent int `json:"sent"`
	Recv int `json:"recv"`
	Min  int `json:"min"`
	Avg  int `json:"avg"`
	Max  int `json:"max"`
}

// tcpPing times the TCP handshake with the SSH port. Unlike ICMP it needs no
// privileges, and it also proves that the port itself is reachable. The count
// is kept low because sshd can penalise clients that connect without logging in.
func tcpPing(ctx context.Context, host string, port, count int) (*PingResult, error) {
	ip, err := resolveServer(ctx, host)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	r := &PingResult{Sent: count}
	var total, lo, hi time.Duration
	for i := range count {
		if i > 0 {
			select {
			case <-time.After(200 * time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		start := time.Now()
		conn, err := net.DialTimeout("tcp4", addr, 3*time.Second)
		if err != nil {
			continue
		}
		d := time.Since(start)
		conn.Close()
		if r.Recv == 0 || d < lo {
			lo = d
		}
		hi = max(hi, d)
		total += d
		r.Recv++
	}
	if r.Recv > 0 {
		r.Min, r.Avg, r.Max = ms(lo), ms(total/time.Duration(r.Recv)), ms(hi)
	}
	return r, nil
}

// ms rounds up so that a very fast reply is not shown as zero.
func ms(d time.Duration) int { return int((d + time.Millisecond - 1) / time.Millisecond) }
