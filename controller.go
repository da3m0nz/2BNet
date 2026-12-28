package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// traceURL reports the caller's public IP as "ip=" and "loc=" lines.
// It is a variable so that the integration test can point it elsewhere.
var traceURL = "https://1.1.1.1/cdn-cgi/trace"

// controller owns the tunnel inside the helper process.
type controller struct {
	opMu   sync.Mutex // serialises connect and disconnect
	cancel context.CancelFunc
	done   chan struct{}

	mu      sync.Mutex
	status  Status
	handler *tunHandler
	feat    *features
}

func newController() *controller {
	c := &controller{feat: newFeatures()}
	c.setState(StateIdle, nil)
	if isLocked() {
		c.setState(StateBlocked, nil)
	}
	return c
}

func (c *controller) setState(state string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if state != c.status.State {
		c.status.Since = time.Now()
	}
	c.status.State = state
	c.status.Error, c.status.Detail = errorCode(err)
	c.status.ServerPing, c.status.NetPing = -1, -1
	if state != StateConnected {
		c.status.UDP = false
		c.status.ExitIP, c.status.ExitLoc = "", ""
	}
}

func (c *controller) update(f func(*Status)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f(&c.status)
}

func (c *controller) snapshot() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.status
	if c.handler != nil {
		s.Up, s.Down = c.handler.up.Load(), c.handler.down.Load()
	}
	s.AdRules, s.AdHits = c.feat.rules(), c.feat.hits.Load()
	return s
}

// applySettings takes effect at once for new lookups and connections.
func (c *controller) applySettings(s Settings) {
	c.feat.apply(s)
	c.mu.Lock()
	h := c.handler
	c.mu.Unlock()
	if h != nil {
		h.reset()
		flushDNSCache()
	}
}

func (c *controller) connect(p ConnectParams) {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.stopRun() // an active kill switch stays up while switching
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel, c.done = cancel, make(chan struct{})
	c.feat.apply(p.Settings)
	c.setState(StateConnecting, nil)
	c.mu.Lock()
	c.status.Profile, c.status.Session, c.handler = p.Profile, rand.Text(), nil
	c.mu.Unlock()
	go func() {
		defer close(c.done)
		err := c.run(ctx, &p)
		if errors.Is(err, errStopped) || ctx.Err() != nil {
			return
		}
		if isLocked() {
			c.setState(StateBlocked, err)
		} else {
			c.setState(StateIdle, err)
		}
	}()
}

func (c *controller) stopRun() {
	if c.cancel != nil {
		c.cancel()
		<-c.done
		c.cancel = nil
	}
}

// disconnect removes everything and restores the normal connection.
func (c *controller) disconnect() {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.stopRun()
	if err := killSwitchOff(); err != nil {
		c.setState(StateBlocked, coded(errFirewall, err))
		return
	}
	if err := markLocked(false); err != nil {
		c.setState(StateBlocked, coded(errFirewall, err))
		return
	}
	c.setState(StateIdle, nil)
}

func enableKillSwitch(t *tunDevice, server netip.AddrPort) error {
	// The marker comes first: if the helper dies in between, the app must
	// offer to unblock rather than leave the user without an explanation.
	wasLocked := isLocked()
	err := markLocked(true)
	if err == nil {
		err = killSwitchOn(t, server)
	}
	if err != nil {
		if !wasLocked && killSwitchOff() == nil {
			markLocked(false)
		}
		return coded(errFirewall, err)
	}
	return nil
}

func (c *controller) run(ctx context.Context, p *ConnectParams) error {
	ip, err := netip.ParseAddr(p.IP)
	if err != nil || !ip.Is4() {
		return coded(errInput, errors.New("host"))
	}
	server := netip.AddrPortFrom(ip, uint16(p.Port))
	if isLocked() {
		if err := enableKillSwitch(nil, server); err != nil {
			return err
		}
	}
	client, err := dialSSH(ctx, server, p)
	if err != nil {
		return err
	}
	defer func() { client.Close() }()

	pool := newSSHPool()
	resolver, err := newTunnelDNS(p.DNS, pool.DialContext, c.feat)
	if err != nil {
		return err
	}
	if err := checkForwarding(ctx, client, p.DNS); err != nil {
		return err
	}
	pool.set(client)
	defer pool.set(nil)

	h := &tunHandler{dial: pool.DialContext, dns: resolver, feat: c.feat}
	dev, err := openTun(ip, p.DNS, h)
	if err != nil {
		return err
	}
	defer dev.close()
	if err := systemDNSSet(p.DNS); err != nil {
		systemDNSRestore()
		return coded(errDNS, err)
	}
	defer systemDNSRestore()
	wasLocked := isLocked()
	// Firewall before routes: nothing can slip out while the tunnel comes up.
	if err := enableKillSwitch(dev, server); err != nil {
		return err
	}
	c.feat.newSession()
	if err := dev.start(); err != nil {
		if !wasLocked && killSwitchOff() == nil {
			markLocked(false)
		}
		return err
	}
	c.mu.Lock()
	c.handler = h
	c.mu.Unlock()
	go c.measureRate(ctx, h)
	go c.feat.keepBlocklist(ctx, pool.DialContext)

	for {
		h.useInterfaceOf(client.LocalAddr())
		c.setState(StateConnected, nil)
		sctx, cancel := context.WithCancel(ctx)
		if p.UDPPort != 0 {
			go h.keepUDP(sctx, p.UDPPort, func(on bool) { c.update(func(s *Status) { s.UDP = on }) })
		}
		c.watch(ctx, client, pool, p.DNS)
		cancel()
		pool.set(nil)
		client.Close()
		if ctx.Err() != nil {
			return errStopped
		}
		c.setState(StateReconnecting, nil)
		next, err := c.redial(ctx, server, p)
		if err != nil {
			if ctx.Err() != nil {
				return errStopped
			}
			return err
		}
		client = next
		pool.set(client)
	}
}

// measureRate keeps the current speed, averaged over the last two seconds.
func (c *controller) measureRate(ctx context.Context, h *tunHandler) {
	type sample struct {
		at       time.Time
		up, down uint64
	}
	last := []sample{{time.Now(), 0, 0}}
	for {
		sleep(ctx, time.Second)
		if ctx.Err() != nil {
			c.update(func(s *Status) { s.UpRate, s.DownRate = 0, 0 })
			return
		}
		now := sample{time.Now(), h.up.Load(), h.down.Load()}
		first := last[0]
		secs := now.at.Sub(first.at).Seconds()
		c.update(func(s *Status) {
			s.UpRate = uint64(float64(now.up-first.up) / secs)
			s.DownRate = uint64(float64(now.down-first.down) / secs)
		})
		if last = append(last, now); len(last) > 2 {
			last = last[1:]
		}
	}
}

// redial retries network errors forever. A changed host key or a rejected
// password stops it, because repeating those is unsafe or gets the IP banned.
func (c *controller) redial(ctx context.Context, server netip.AddrPort, p *ConnectParams) (*ssh.Client, error) {
	delay := time.Second
	for {
		client, err := dialSSH(ctx, server, p)
		if err == nil {
			return client, nil
		}
		if code, _ := errorCode(err); code != errUnreachable {
			return nil, err
		}
		c.setState(StateReconnecting, err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		delay = min(delay*2, 15*time.Second)
	}
}

// watch returns when the SSH connection is dead or ctx is cancelled.
func (c *controller) watch(ctx context.Context, client *ssh.Client, pool *sshPool, dnsServer string) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { client.Wait(); cancel() }()
	go func() {
		for ctx.Err() == nil {
			if ip, loc, err := publicIP(ctx, pool.DialContext); err == nil {
				if ctx.Err() == nil {
					c.update(func(s *Status) { s.ExitIP, s.ExitLoc = ip, loc })
				}
				return
			}
			sleep(ctx, 5*time.Second)
		}
	}()
	go func() {
		for ctx.Err() == nil {
			start := time.Now()
			conn, err := pool.DialContext(ctx, "tcp", dnsProbeAddr(dnsServer))
			v := -1
			if err == nil {
				v = ms(time.Since(start))
				conn.Close()
			}
			if ctx.Err() == nil {
				c.update(func(s *Status) { s.NetPing = v })
			}
			sleep(ctx, 10*time.Second)
		}
	}()
	for ctx.Err() == nil {
		rtt, err := sshRTT(client)
		if err != nil {
			return
		}
		if ctx.Err() == nil {
			c.update(func(s *Status) { s.ServerPing = ms(rtt) })
		}
		sleep(ctx, keepaliveInterval)
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func dnsProbeAddr(server string) string {
	if dohServers[server] != "" {
		return net.JoinHostPort(server, "443")
	}
	return net.JoinHostPort(server, "53")
}

// checkForwarding catches servers with AllowTcpForwarding off before the
// system's traffic is sent into a tunnel that cannot carry it.
func checkForwarding(ctx context.Context, client *ssh.Client, dnsServer string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, "tcp", dnsProbeAddr(dnsServer))
	if err == nil {
		conn.Close()
		return nil
	}
	var oce *ssh.OpenChannelError
	if errors.As(err, &oce) && oce.Reason == ssh.Prohibited {
		return coded(errForwarding, err)
	}
	return coded(errDNS, fmt.Errorf("DNS server not reachable from the SSH server: %w", err))
}

func publicIP(ctx context.Context, dial dialFunc) (ip, loc string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, traceURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 8192))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "ip="); ok {
			ip = v
		}
		if v, ok := strings.CutPrefix(sc.Text(), "loc="); ok {
			loc = v
		}
	}
	if _, err := netip.ParseAddr(ip); err != nil {
		return "", "", err
	}
	return ip, loc, nil
}
