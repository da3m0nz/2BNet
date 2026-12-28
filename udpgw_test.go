package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeRelay speaks the udpgw protocol and echoes every datagram.
func fakeRelay(t *testing.T) (dial dialFunc) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var clients sync.Map
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				seen := &bytes.Buffer{} // everything received, to explain a bad frame
				r := bufio.NewReader(io.TeeReader(c, seen))
				for {
					var n [2]byte
					if _, err := io.ReadFull(r, n[:]); err != nil {
						return
					}
					b := make([]byte, 2+int(binary.LittleEndian.Uint16(n[:])))
					copy(b, n[:])
					if _, err := io.ReadFull(r, b[2:]); err != nil {
						return
					}
					if len(b) < 5 {
						_, ours := clients.Load(c.RemoteAddr().String())
						all := seen.Bytes()
						t.Errorf("bad frame from %v (our client: %v), %d bytes: %x ... %x", c.RemoteAddr(), ours,
							len(all), all[:min(200, len(all))], all[max(0, len(all)-200):])
						return
					}
					if b[2]&udpgwKeepalive == 0 {
						b[2] = 0
						c.Write(b)
					}
				}
			}()
		}
	}()
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", l.Addr().String())
		if err == nil {
			clients.Store(c.LocalAddr().String(), true)
		}
		return c, err
	}
}

func TestUDPGatewayEvictsIdleFlows(t *testing.T) {
	var up, down atomic.Uint64
	g, err := dialUDPGateway(context.Background(), fakeRelay(t), 1, &up, &down)
	if err != nil {
		t.Fatal(err)
	}
	remote := netip.MustParseAddrPort("192.0.2.1:5000")
	evicted := make(chan int, udpgwMaxFlows*2)
	got := make(chan string, 1)
	var flows []*udpFlow
	for i := range udpgwMaxFlows {
		flows = append(flows, g.open(remote, func(b []byte) { got <- string(b) }, func() { evicted <- i }))
		time.Sleep(10 * time.Microsecond)
	}
	g.send(flows[0], []byte("hello")) // no longer the oldest
	if s := <-got; s != "hello" {
		t.Fatal(s)
	}
	g.open(remote, func([]byte) {}, func() {})
	if i := <-evicted; i != 1 {
		t.Fatalf("evicted flow %d instead of the idle one", i)
	}
	g.send(flows[1], []byte("gone")) // must not use the ID's new owner
	g.close()
	for range udpgwMaxFlows - 1 {
		select {
		case <-evicted:
		case <-time.After(time.Second):
			t.Fatal("flows were not closed with the gateway")
		}
	}
	if up.Load() < 5 || down.Load() < 5 {
		t.Fatal("traffic was not counted")
	}
}

func TestUDPAllowed(t *testing.T) {
	for a, want := range map[string]bool{
		"8.8.8.8:3478": true, "8.8.8.8:443": false, "224.0.0.251:5353": false, "255.255.255.255:67": false,
		"172.29.0.3:137": false, "169.254.1.1:1": false, "[2001:db8::1]:1": false,
	} {
		if udpAllowed(netip.MustParseAddrPort(a)) != want {
			t.Error(a)
		}
	}
}

func TestParseSTUN(t *testing.T) {
	id := []byte("abcdefghijkl")
	b := append([]byte{1, 1, 0, 20, 0x21, 0x12, 0xa4, 0x42}, id...)
	b = append(b, 0x80, 0x22, 0, 2, 'x', 'y', 0, 0) // padded attribute first
	b = append(b, 0, 0x20, 0, 8, 0, 1, 1, 2, 203^0x21, 0^0x12, 113^0xa4, 7^0x42)
	if ip := parseSTUN(b, id); ip != "203.0.113.7" {
		t.Fatal(ip)
	}
	for i := range b { // must not panic on short input
		parseSTUN(b[:i], id)
	}
	if parseSTUN(b, []byte("another-id..")) != "" {
		t.Fatal("answer to another request accepted")
	}
}
