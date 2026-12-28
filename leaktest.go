package main

import (
	"context"
	"crypto/rand"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

// The leak test runs in the app, an ordinary program without privileges. It
// tries to get out by each path a real program could use.

const (
	checkPass    = "pass"
	checkFail    = "fail"
	checkUnknown = "unknown" // could not be decided, for example a timeout
)

type Check struct {
	Name   string `json:"name"` // ip, dns, ipv6, udp, bypass, bypass_dns
	Result string `json:"result"`
	Detail string `json:"detail,omitempty"`
}

// Variables, so that the integration test can point them elsewhere.
var (
	leakUDPAddr  = "162.159.200.1:123" // time.cloudflare.com
	leakIPv6Addr = "[2606:4700:4700::1111]:443"
	leakDNSAddr  = "1.1.1.1:53"
)

// Names under this suffix are answered by the tunnel's own resolver and never
// forwarded. If the system's lookup returns the magic address, then the
// system's DNS goes through the tunnel.
const dnsCheckSuffix = ".leaktest.example."

var dnsCheckAddr = netip.MustParseAddr("198.18.43.66")

func answerDNSCheck(q *dns.Msg) *dns.Msg {
	n := q.Question[0]
	if n.Qtype != dns.TypeA || !strings.HasSuffix(strings.ToLower(n.Name), dnsCheckSuffix) {
		return nil
	}
	m := new(dns.Msg).SetReply(q)
	m.RecursionAvailable = true
	m.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: n.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0},
		A:   dnsCheckAddr.AsSlice(),
	}}
	return m
}

func runLeakTest(ctx context.Context, exitIP string) []Check {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	tests := []func(context.Context, string) Check{
		checkIP, checkDNS, checkIPv6, checkUDP, checkBypass, checkBypassDNS,
	}
	out := make([]Check, len(tests))
	var wg sync.WaitGroup
	for i, f := range tests {
		wg.Go(func() { out[i] = f(ctx, exitIP) })
	}
	wg.Wait()
	return out
}

// worst is what the summary line shows.
func worst(cs []Check) string {
	r := checkPass
	for _, c := range cs {
		if c.Result == checkFail {
			return checkFail
		}
		if c.Result == checkUnknown {
			r = checkUnknown
		}
	}
	return r
}

func checkIP(ctx context.Context, exitIP string) Check {
	c := Check{Name: "ip", Result: checkUnknown}
	for range 3 {
		ip, _, err := publicIP(ctx, (&net.Dialer{}).DialContext)
		if err == nil {
			c.Detail, c.Result = ip, checkFail
			if ip == exitIP {
				c.Result = checkPass
			}
			return c
		}
		sleep(ctx, time.Second)
	}
	return c
}

func checkDNS(ctx context.Context, _ string) Check {
	c := Check{Name: "dns", Result: checkUnknown}
	name := strings.ToLower(rand.Text()) + dnsCheckSuffix
	for range 2 {
		tctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		ips, err := net.DefaultResolver.LookupNetIP(tctx, "ip4", name)
		cancel()
		if err == nil {
			c.Result = checkFail // somebody else answered
			if len(ips) == 1 && ips[0].Unmap() == dnsCheckAddr {
				c.Result = checkPass
			}
			return c
		}
		if de, ok := err.(*net.DNSError); ok && de.IsNotFound {
			c.Result = checkFail // an outside resolver said the name does not exist
			return c
		}
	}
	return c
}

func checkIPv6(ctx context.Context, _ string) Check {
	c := Check{Name: "ipv6", Result: checkPass}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp6", leakIPv6Addr)
	if err == nil {
		c.Result = checkFail
		if a, ok := conn.LocalAddr().(*net.TCPAddr); ok {
			c.Detail = a.IP.String()
		}
		conn.Close()
	}
	return c
}

// checkUDP asks a public time server for the time. Any answer means that UDP,
// and so WebRTC, can reach the internet outside the tunnel.
func checkUDP(ctx context.Context, _ string) Check {
	c := Check{Name: "udp", Result: checkPass}
	if udpAnswers(ctx, &net.Dialer{}, leakUDPAddr, ntpRequest()) {
		c.Result = checkFail
	}
	return c
}

func ntpRequest() []byte {
	b := make([]byte, 48)
	b[0] = 0x23 // version 4, client
	return b
}

func udpAnswers(ctx context.Context, d *net.Dialer, addr string, payload []byte) bool {
	conn, err := d.DialContext(ctx, "udp4", addr)
	if err != nil {
		return false
	}
	defer conn.Close()
	b := make([]byte, 1500)
	for range 3 {
		conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write(payload); err != nil {
			continue
		}
		if n, err := conn.Read(b); err == nil && n > 0 {
			return true
		}
	}
	return false
}

// checkBypass forces connections onto each real network card. This is what the
// kill switch has to stop, whatever the routing table says.
func checkBypass(ctx context.Context, exitIP string) Check {
	c := Check{Name: "bypass", Result: checkPass}
	for _, r := range eachPhysical(func(d *net.Dialer) string {
		tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		ip, _, err := publicIP(tctx, d.DialContext)
		if err != nil {
			return ""
		}
		return ip
	}) {
		if r != "" && r != exitIP {
			c.Result, c.Detail = checkFail, r
		}
	}
	return c
}

func checkBypassDNS(ctx context.Context, _ string) Check {
	c := Check{Name: "bypass_dns", Result: checkPass}
	q, err := new(dns.Msg).SetQuestion(".", dns.TypeNS).Pack()
	if err != nil {
		return Check{Name: c.Name, Result: checkUnknown}
	}
	for _, leaked := range eachPhysical(func(d *net.Dialer) bool { return udpAnswers(ctx, d, leakDNSAddr, q) }) {
		if leaked {
			c.Result = checkFail
		}
	}
	return c
}

// eachPhysical runs f in parallel with a dialer bound to every network card
// that is up and has an IPv4 address, except loopback and our own tunnel.
func eachPhysical[T any](f func(*net.Dialer) T) []T {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var out []T
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		var ip net.IP
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				ip = n.IP
			}
		}
		if ip == nil || ip.Equal(net.IP(tunAddr4.Addr().AsSlice())) {
			continue
		}
		wg.Go(func() {
			v := f(&net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
				var serr error
				if err := c.Control(func(fd uintptr) { serr = bindToInterface(fd, i) }); err != nil {
					return err
				}
				return serr
			}})
			mu.Lock()
			out = append(out, v)
			mu.Unlock()
		})
	}
	wg.Wait()
	return out
}
