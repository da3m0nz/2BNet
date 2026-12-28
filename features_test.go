package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestCleanDomains(t *testing.T) {
	got, err := cleanDomains([]string{" https://Bank.IR/login?x=1 ", "*.example.com", ".ir", "", "bank.ir", "مثال.ایران", "a.b:8443"})
	want := []string{"bank.ir", "example.com", "ir", "xn--mgbh0fb.xn--mgba3a4f16a", "a.b"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"a b", "1.2.3.4", "-x.com", "a..b", "*", "http://", strings.Repeat("a", 64) + ".com", "x;y"} {
		if got, err := cleanDomains([]string{bad}); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func TestDomainSet(t *testing.T) {
	s := newDomainSet([]string{"ads.com", "ir"})
	for n, want := range map[string]bool{"ads.com.": true, "X.ADS.com": true, "bads.com": false, "com": false, "bank.ir": true, "ir.com": false, "": false, ".": false} {
		if s.match(n) != want {
			t.Error(n)
		}
	}
}

func TestRefuse(t *testing.T) {
	f := newFeatures()
	f.setBlocklist(parseBlocklist([]byte("# x\nads.com\r\nbank.ir\ncom\n")))
	doh := netip.MustParseAddrPort("8.8.8.8:443")
	if f.refuse("ads.com.") || f.refuse("dns.google.") || f.refuseAddr(doh) {
		t.Error("acts while everything is off")
	}
	f.apply(Settings{AdBlock: true, AdAllow: []string{"ok.ads.com"}, Direct: []string{"ir"}, DirectOn: true})
	for n, want := range map[string]bool{"x.ads.com.": true, "ok.ads.com.": false, "example.com.": false, "bank.ir.": false, "dns.google.": true} {
		if f.refuse(n) != want {
			t.Error(n)
		}
	}
	// The app's own checks use 1.1.1.1:443.
	if !f.refuseAddr(doh) || f.refuseAddr(netip.MustParseAddrPort("1.1.1.1:443")) || f.refuseAddr(netip.MustParseAddrPort("8.8.8.8:80")) {
		t.Error("encrypted DNS addresses")
	}
	f.apply(Settings{Direct: []string{"ir"}})
	if f.isDirect("bank.ir.") {
		t.Error("direct sites are off")
	}
}

func TestDirectSitesHideNoName(t *testing.T) {
	f := newFeatures()
	f.apply(Settings{Direct: []string{"bank.ir"}, DirectOn: true})
	d, _ := newTunnelDNS("192.0.2.53", func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }, f)
	m := d.handle(context.Background(), new(dns.Msg).SetQuestion("bank.ir.", dns.TypeHTTPS))
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
		t.Fatal(m)
	}
}

// sniff runs sniffName against a client and returns everything it read too.
func sniff(t *testing.T, client func(net.Conn)) (string, []byte) {
	a, b := net.Pipe()
	defer b.Close()
	go func() { client(a); a.Close() }()
	return sniffName(b)
}

type slowConn struct{ net.Conn }

func (c slowConn) Write(b []byte) (int, error) { // one byte at a time
	for i := range b {
		if _, err := c.Conn.Write(b[i : i+1]); err != nil {
			return i, err
		}
	}
	return len(b), nil
}

func TestSniffName(t *testing.T) {
	name, head := sniff(t, func(c net.Conn) { tls.Client(slowConn{c}, &tls.Config{ServerName: "www.bank.ir"}).Handshake() })
	if name != "www.bank.ir" || head[0] != 0x16 {
		t.Errorf("TLS: %q", name)
	}
	const req = "POST /x HTTP/1.1\r\nHost: bank.ir:80\r\nContent-Length: 4\r\n\r\nbody"
	name, head = sniff(t, func(c net.Conn) { io.WriteString(c, req) })
	if name != "bank.ir" || !strings.HasPrefix(req, string(head)) || !strings.Contains(string(head), "\r\n\r\n") {
		t.Errorf("HTTP: %q %q", name, head)
	}
	for _, junk := range []string{"\x16\x03\x01\xff\xff", "\x16", "GET", "SSH-2.0-x\r\n", "\x00\x01", "Zzz\r\n\r\n"} {
		if name, head := sniff(t, func(c net.Conn) { io.WriteString(c, junk) }); name != "" || string(head) != junk {
			t.Errorf("%q: name %q, read %q", junk, name, head)
		}
	}
	start := time.Now() // a server that speaks first
	if name, _ := sniff(t, func(c net.Conn) { time.Sleep(2 * time.Second) }); name != "" || time.Since(start) > 1500*time.Millisecond {
		t.Error("waits too long for a silent client")
	}
}
