package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// systemLeakTest runs the real adapter, routes, DNS and firewall of this OS.
// Only the SSH part is replaced: every tunnelled connection ends at a local
// web server that answers with a marker no real site would send.
func systemLeakTest(t *testing.T, server netip.AddrPort) {
	const marker = "through the 2BNet tunnel"
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, marker) }))
	defer web.Close()
	var up dialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", web.Listener.Addr().String())
	}
	get := func() string {
		// A separate program, because the firewall treats our own one specially.
		out, _ := exec.Command("curl", "-s", "-m", "6", "http://1.0.0.1/").CombinedOutput()
		return string(out)
	}
	udp := func() bool {
		c, err := net.Dial("udp4", "8.8.8.8:53")
		if err != nil {
			return false
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		// A minimal query for the root zone.
		c.Write([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1})
		n, _ := c.Read(make([]byte, 512))
		return n > 0
	}
	if strings.Contains(get(), marker) {
		t.Fatal("marker visible before the test")
	}
	if !udp() {
		t.Log("note: this machine cannot send UDP directly even without the kill switch")
	}

	// Without protection the test must notice. Not every runner has open UDP.
	seen := map[string]string{}
	for _, c := range runLeakTest(context.Background(), "192.0.2.99", false) {
		t.Logf("unprotected: %+v", c)
		seen[c.Name] = c.Result
	}
	for _, name := range []string{"ip", "dns", "bypass"} {
		if seen[name] != checkFail {
			t.Errorf("leak test missed %q on an unprotected system: %s", name, seen[name])
		}
	}

	outside, err := net.Dial("tcp4", "1.0.0.1:80") // tells which network card is in use
	if err != nil {
		t.Fatal(err)
	}
	outside.Close()
	if err := killSwitchOn(nil, server); err != nil {
		t.Fatal("kill switch without tunnel: ", err)
	}
	defer killSwitchOff()
	if out := get(); out != "" {
		t.Errorf("leak with kill switch only: %q", out)
	}
	if udp() {
		t.Error("UDP leak with kill switch only")
	}

	feat := newFeatures()
	resolver, _ := newTunnelDNS("192.0.2.53", up, feat)
	h := &tunHandler{dial: up, dns: resolver, feat: feat}
	dev, err := openTun(server.Addr(), "1.1.1.1", h)
	if err != nil {
		t.Fatal(err)
	}
	// Same order as controller.run.
	if err := systemDNSSet("1.1.1.1"); err != nil {
		dev.close()
		t.Fatal(err)
	}
	defer systemDNSRestore()
	if err := killSwitchOn(dev, server); err != nil {
		dev.close()
		t.Fatal(err)
	}
	if err := dev.start(); err != nil {
		dev.close()
		t.Fatal(err)
	}
	out := ""
	for range 5 { // a new adapter needs a moment on Windows
		if out = get(); out == marker {
			break
		}
		time.Sleep(time.Second)
	}
	if out != marker {
		t.Errorf("traffic does not enter the tunnel: %q", out)
	}
	// The leak test itself, on this OS's resolver and network cards. The exit
	// IP is unknown to the fake server, so only the other checks count.
	for _, c := range runLeakTest(context.Background(), "", false) {
		t.Logf("leak test: %+v", c)
		if c.Name != "ip" && c.Result != checkPass {
			t.Errorf("leak test %s: %s %s", c.Name, c.Result, c.Detail)
		}
	}
	// Reconnecting has to work while everything else is blocked.
	if c, err := net.DialTimeout("tcp4", server.String(), 6*time.Second); err != nil {
		t.Error("the kill switch blocks the way to the server: ", err)
	} else {
		if !strings.HasPrefix(c.LocalAddr().String(), outside.LocalAddr().(*net.TCPAddr).IP.String()+":") {
			t.Error("the connection to the server goes into the tunnel: ", c.LocalAddr())
		}
		c.Close()
	}
	// A direct site, on an address that a site in the tunnel shares.
	h.useInterfaceOf(outside.LocalAddr())
	if h.physical.Load() == nil {
		t.Error("network card not found")
	}
	feat.apply(Settings{DirectOn: true, Direct: []string{"direct.example"}})
	site := func(host string) string {
		out, _ := exec.Command("curl", "-s", "-i", "-m", "8", "-H", "Host: "+host, "http://1.0.0.1/").CombinedOutput()
		return string(out)
	}
	if out := site("direct.example"); !strings.Contains(out, marker) {
		t.Errorf("direct before its address is known: %q", out)
	}
	rr, _ := dns.NewRR("direct.example. 60 IN A 1.0.0.1")
	feat.learn(&dns.Msg{Answer: []dns.RR{rr}})
	if !feat.maybeDirect(netip.MustParseAddr("1.0.0.1")) {
		t.Error("the firewall could not be opened for a direct site")
	}
	if out := site("direct.example"); !strings.Contains(out, "HTTP/") || strings.Contains(out, marker) {
		t.Errorf("a direct site is not reached directly: %q", out)
		i := *h.physical.Load()
		_, err := boundDialer(i).Dial("tcp4", "1.0.0.1:80")
		t.Logf("bound to %q (%d): %v", i.Name, i.Index, err)
		_, err = (&net.Dialer{LocalAddr: &net.TCPAddr{IP: outside.LocalAddr().(*net.TCPAddr).IP}}).Dial("tcp4", "1.0.0.1:80")
		t.Logf("with its address: %v", err)
	}
	if out := site("other.example"); !strings.Contains(out, marker) {
		t.Errorf("another site on the same address left the tunnel: %q", out)
	}
	feat.apply(Settings{})
	flushDNSCache()
	if out := site("direct.example"); !strings.Contains(out, marker) {
		t.Errorf("direct sites are off, but one still goes directly: %q", out)
	}
	bound := boundDialer(*h.physical.Load())
	bound.Timeout = 4 * time.Second // the firewall drops silently on macOS
	if c, err := bound.Dial("tcp4", "1.0.0.1:80"); err == nil {
		c.Close()
		t.Error("the firewall stays open after direct sites are switched off")
	}
	// UDP through a relay that echoes: only the tunnel can answer here.
	g, err := dialUDPGateway(context.Background(), fakeRelay(t), 1, &h.up, &h.down)
	if err != nil {
		t.Fatal(err)
	}
	h.gw.Store(g)
	if b := udpAsk(context.Background(), &net.Dialer{}, "192.0.2.77:5000", []byte("echo")); string(b) != "echo" {
		t.Errorf("UDP does not go through the tunnel: %q", b)
	}
	g.close()
	// Close with DNS answers still on their way. The system reuses the closed
	// device's descriptor, so they must not turn up in new connections.
	for i := range 200 {
		q, _ := new(dns.Msg).SetQuestion(fmt.Sprintf("late%d.example.com.", i), dns.TypeA).Pack()
		if c, err := net.Dial("udp", "1.1.1.1:53"); err == nil {
			c.Write(q)
			defer c.Close()
		}
	}
	dev.close()
	checkNoStrayData(t)
	if out := get(); out != "" {
		t.Errorf("leak after the tunnel died: %q", out)
	}
	systemDNSRestore()
	if err := killSwitchOff(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(get(), marker) {
		t.Error("tunnel still in use after teardown")
	}
	c, err := net.DialTimeout("tcp4", "1.0.0.1:80", 6*time.Second)
	if err != nil {
		t.Error("network not restored: ", err)
	} else {
		c.Close()
	}
}

// checkNoStrayData opens connections that carry nothing and expects nothing.
func checkNoStrayData(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var wg sync.WaitGroup
	silent := func(c net.Conn) {
		defer c.Close()
		b := make([]byte, 64)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if n, _ := c.Read(b); n > 0 {
			t.Errorf("a new connection received stray data: %x", b[:n])
		}
	}
	for range 20 {
		a, err := net.Dial("tcp4", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		b, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		wg.Go(func() { silent(a) })
		wg.Go(func() { silent(b) })
	}
	wg.Wait()
}
