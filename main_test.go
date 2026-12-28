package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miekg/dns"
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
	d, err := newTunnelDNS("1.1.1.1", (&net.Dialer{}).DialContext)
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
	d, _ := newTunnelDNS("192.0.2.53", func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed })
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
