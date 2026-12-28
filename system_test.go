package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"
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

	resolver, _ := newTunnelDNS("192.0.2.53", up)
	dev, err := openTun(server.Addr(), "1.1.1.1", &tunHandler{dial: up, dns: resolver})
	if err != nil {
		t.Fatal(err)
	}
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
	dev.close()
	if out := get(); out != "" {
		t.Errorf("leak after the tunnel died: %q", out)
	}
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
