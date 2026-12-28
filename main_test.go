package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/zalando/go-keyring"
)

func TestDoHAndCache(t *testing.T) {
	hits := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		b := make([]byte, 4096)
		n, _ := r.Body.Read(b)
		q := new(dns.Msg)
		if err := q.Unpack(b[:n]); err != nil {
			t.Error(err)
		}
		m := new(dns.Msg).SetReply(q)
		for range 60 {
			rr, _ := dns.NewRR(q.Question[0].Name + " 60 IN A 192.0.2.1")
			m.Answer = append(m.Answer, rr)
		}
		out, _ := m.Pack()
		w.Write(out)
	}))
	defer srv.Close()
	d, err := newTunnelDNS("1.1.1.1", (&net.Dialer{}).DialContext, newFeatures())
	if err != nil {
		t.Fatal(err)
	}
	d.doh, d.http = srv.URL, srv.Client()

	ask := func(id uint16, name string, edns bool) *dns.Msg {
		q := new(dns.Msg).SetQuestion(name, dns.TypeA)
		q.Id = id
		if edns {
			q.SetEdns0(4096, false)
		}
		b, _ := q.Pack()
		m := new(dns.Msg)
		if err := m.Unpack(d.handleUDP(context.Background(), b)); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := ask(7, "Example.test.", true); m.Id != 7 || len(m.Answer) != 60 || m.Truncated {
		t.Fatalf("bad reply: %v", m)
	}
	if m := ask(8, "example.test.", false); m.Id != 8 || !m.Truncated {
		t.Fatalf("a client without EDNS must get a truncated reply: %v", m.MsgHdr)
	}
	if hits != 1 {
		t.Fatalf("cache missed: %d upstream queries", hits)
	}
}

func TestDNSFailureIsServfail(t *testing.T) {
	d, _ := newTunnelDNS("192.0.2.53", func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }, newFeatures())
	if m := d.handle(context.Background(), new(dns.Msg).SetQuestion("a.test.", dns.TypeA)); m.Rcode != dns.RcodeServerFailure {
		t.Fatal(m.Rcode)
	}
}

func TestPingUnreachable(t *testing.T) {
	l, _ := net.Listen("tcp4", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	r, err := tcpPing(context.Background(), "127.0.0.1", port, 2)
	if err != nil || r.Recv != 0 || r.Sent != 2 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestUsageCountsOnce(t *testing.T) {
	u := loadUsage(filepath.Join(t.TempDir(), "none.json"))
	d1 := time.Date(2026, 3, 1, 23, 59, 0, 0, time.Local)
	d2 := d1.Add(2 * time.Minute)
	u.add("p", "s1", traffic{10, 100}, d1)
	u.add("p", "s1", traffic{10, 100}, d1) // repeated status
	u.add("p", "s1", traffic{15, 150}, d2) // after midnight
	u.add("p", "s2", traffic{1, 2}, d2)    // new session starts from zero
	u.add("q", "s3", traffic{7, 7}, d2)
	today, month := u.sum("p", d2)
	if today != (traffic{6, 52}) || month != (traffic{16, 152}) {
		t.Fatal(today, month)
	}
	u.add("p", "s4", traffic{1, 1}, d2.AddDate(0, 0, 90))
	if len(u.Days["p"]) != 1 {
		t.Fatal("old days were not removed", u.Days["p"])
	}
}

func TestMigrateFromV01(t *testing.T) {
	keyring.MockInit()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "profile.json"), []byte(`{"host":"203.0.113.1","port":22,"user":"me","dns":"1.1.1.1","host_key":"ssh-ed25519 AAAA"}`), 0o600)
	keyring.Set(keyringService, "me@203.0.113.1:22", "secret")
	for range 2 { // the second load reads the new file
		s, err := loadProfiles(dir)
		if err != nil || len(s.Profiles) != 1 {
			t.Fatal(s, err)
		}
		p, ok := s.get(s.Active)
		if !ok || p.Host != "203.0.113.1" || p.HostKey == "" {
			t.Fatalf("%+v", p)
		}
		if pw, _ := keyring.Get(keyringService, p.ID); pw != "secret" {
			t.Fatal("password was not carried over")
		}
	}
	if _, err := keyring.Get(keyringService, "me@203.0.113.1:22"); err == nil {
		t.Fatal("old keychain entry is still there")
	}
}

func TestDNSCheckIsNotForwarded(t *testing.T) {
	d, _ := newTunnelDNS("192.0.2.53", func(context.Context, string, string) (net.Conn, error) {
		t.Error("the check name left the resolver")
		return nil, net.ErrClosed
	}, newFeatures())
	m := d.handle(context.Background(), new(dns.Msg).SetQuestion("AbC"+dnsCheckSuffix, dns.TypeA))
	if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != dnsCheckAddr.String() {
		t.Fatal(m)
	}
}

func TestMsRoundsUp(t *testing.T) {
	if ms(time.Microsecond) != 1 || ms(20*time.Millisecond) != 20 {
		t.Fatal(ms(time.Microsecond), ms(20*time.Millisecond))
	}
}

func TestValidateTarget(t *testing.T) {
	for host, good := range map[string]bool{"203.0.113.1": true, "vpn.example.com": true, "::1": false, "a b": false, "": false, "-x": false, "x;y": false} {
		if (validateTarget(host, 22) == nil) != good {
			t.Error(host)
		}
	}
	if validateTarget("a.test", 0) == nil || validateTarget("a.test", 65536) == nil {
		t.Error("port range")
	}
}
