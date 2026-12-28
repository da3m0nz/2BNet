package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// SSH carries only TCP. To carry UDP, packets are framed into one TCP stream
// to badvpn-udpgw, a small relay that listens on the server's loopback.
//
// Frame:   uint16 length (little endian), then the message.
// Message: uint8 flags, uint16 connection ID (little endian), then the remote
// address (IPv4 and port, network order) and the datagram.
//
// The relay keeps one UDP socket per connection ID, and each ID has one remote
// address.

const (
	udpgwKeepalive = 1 << 0
	udpgwRebind    = 1 << 1
	udpgwIPv6      = 1 << 3

	udpgwDefaultPort = 7300
	udpgwMaxFlows    = 256 // the relay's default limit per client
	udpgwMaxPayload  = 65000
	udpgwQueue       = 512
)

var (
	udpgwRetry     = "15s"        // variable for the integration test
	udpgwProbeAddr = "1.1.1.1:53" // asked for a DNS answer to prove the relay works
	errUDPGWClosed = errors.New("udpgw closed")
)

type udpFlow struct {
	id     uint16
	remote netip.AddrPort
	recv   func([]byte)
	evict  func()
	rebind bool // tell the relay to forget the ID's previous owner
	used   time.Time
}

type udpGateway struct {
	conn     net.Conn
	out      chan []byte
	done     chan struct{}
	stop     sync.Once
	up, down *atomic.Uint64

	mu    sync.Mutex
	flows map[uint16]*udpFlow
	next  uint16
}

// dialUDPGateway connects to the relay and checks that UDP really works.
func dialUDPGateway(ctx context.Context, dial dialFunc, port int, up, down *atomic.Uint64) (*udpGateway, error) {
	conn, err := dial(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	g := &udpGateway{
		conn: conn, out: make(chan []byte, udpgwQueue), done: make(chan struct{}),
		up: up, down: down, flows: map[uint16]*udpFlow{},
	}
	go g.writeLoop()
	go g.readLoop()
	if err := g.probe(ctx); err != nil {
		g.close()
		return nil, err
	}
	return g, nil
}

func (g *udpGateway) probe(ctx context.Context) error {
	q, err := new(dns.Msg).SetQuestion(".", dns.TypeNS).Pack()
	if err != nil {
		return err
	}
	got := make(chan struct{}, 1)
	f := g.open(netip.MustParseAddrPort(udpgwProbeAddr), func([]byte) {
		select {
		case got <- struct{}{}:
		default:
		}
	}, func() {})
	defer g.release(f)
	for range 4 {
		g.send(f, q)
		select {
		case <-got:
			return nil
		case <-g.done:
			return errUDPGWClosed
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(1500 * time.Millisecond):
		}
	}
	return errors.New("udpgw does not relay UDP")
}

func (g *udpGateway) close() {
	g.stop.Do(func() {
		close(g.done)
		g.conn.Close()
		g.mu.Lock()
		flows := g.flows
		g.flows = map[uint16]*udpFlow{}
		g.mu.Unlock()
		for _, f := range flows {
			f.evict()
		}
	})
}

// open registers a flow. At the relay's limit, the one idle longest goes.
func (g *udpGateway) open(remote netip.AddrPort, recv func([]byte), evict func()) *udpFlow {
	f := &udpFlow{remote: remote, recv: recv, evict: evict, rebind: true, used: time.Now()}
	var victim *udpFlow
	g.mu.Lock()
	if len(g.flows) >= udpgwMaxFlows {
		for _, o := range g.flows {
			if victim == nil || o.used.Before(victim.used) {
				victim = o
			}
		}
		delete(g.flows, victim.id)
	}
	// IDs go around the whole 16-bit range. Reusing one soon could hand a late
	// answer for its previous owner to the new one. The relay limits how many
	// IDs are open, not their values, and drops the oldest by itself.
	for g.flows[g.next] != nil {
		g.next++
	}
	f.id = g.next
	g.next++
	g.flows[f.id] = f
	g.mu.Unlock()
	if victim != nil {
		victim.evict()
	}
	return f
}

func (g *udpGateway) release(f *udpFlow) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.flows[f.id] == f {
		delete(g.flows, f.id)
	}
}

// send queues a datagram. A full queue drops it, as a congested network would:
// for calls and games a late packet is worse than a lost one.
func (g *udpGateway) send(f *udpFlow, data []byte) {
	if len(data) > udpgwMaxPayload {
		return
	}
	g.mu.Lock()
	if g.flows[f.id] != f {
		g.mu.Unlock()
		return
	}
	flags := byte(0)
	if f.rebind {
		flags = udpgwRebind
	}
	f.used = time.Now()
	b := encodeUDPGW(flags, f.id, f.remote, data)
	select {
	case g.out <- b:
		f.rebind = false
		g.up.Add(uint64(len(data)))
	default:
	}
	g.mu.Unlock()
}

func encodeUDPGW(flags byte, id uint16, remote netip.AddrPort, data []byte) []byte {
	b := make([]byte, 2, 11+len(data))
	b = append(b, flags)
	b = binary.LittleEndian.AppendUint16(b, id)
	if flags&udpgwKeepalive == 0 {
		b = append(b, remote.Addr().Unmap().AsSlice()...)
		b = binary.BigEndian.AppendUint16(b, remote.Port())
		b = append(b, data...)
	}
	binary.LittleEndian.PutUint16(b, uint16(len(b)-2))
	return b
}

func (g *udpGateway) writeLoop() {
	defer g.close()
	// The relay drops clients that are silent for 20 seconds.
	keepalive := time.NewTicker(8 * time.Second)
	defer keepalive.Stop()
	for {
		var b []byte
		select {
		case b = <-g.out:
		case <-keepalive.C:
			b = encodeUDPGW(udpgwKeepalive, 0, netip.AddrPort{}, nil)
		case <-g.done:
			return
		}
		if _, err := g.conn.Write(b); err != nil {
			return
		}
	}
}

func (g *udpGateway) readLoop() {
	defer g.close()
	r := bufio.NewReaderSize(g.conn, 64<<10)
	var size [2]byte
	for {
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return
		}
		b := make([]byte, binary.LittleEndian.Uint16(size[:]))
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		if len(b) < 9 || b[0]&(udpgwKeepalive|udpgwIPv6) != 0 {
			continue
		}
		id := binary.LittleEndian.Uint16(b[1:])
		ip, _ := netip.AddrFromSlice(b[3:7])
		from := netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[7:]))
		g.mu.Lock()
		f := g.flows[id]
		if f != nil && f.remote == from { // else a late answer to a previous owner
			f.used = time.Now()
		} else {
			f = nil
		}
		g.mu.Unlock()
		if f != nil {
			g.down.Add(uint64(len(b) - 9))
			f.recv(b[9:])
		}
	}
}

// keepUDP holds a relay connection for as long as the SSH connection lives. It
// keeps trying, so installing the relay takes effect without reconnecting.
func (h *tunHandler) keepUDP(ctx context.Context, port int, onChange func(bool)) {
	retry, err := time.ParseDuration(udpgwRetry)
	if err != nil {
		panic(err)
	}
	for ctx.Err() == nil {
		g, err := dialUDPGateway(ctx, h.dial, port, &h.up, &h.down)
		if err == nil {
			h.udpSeen.Store(true)
			h.gw.Store(g)
			h.reset()
			onChange(true)
			select {
			case <-g.done:
			case <-ctx.Done():
				g.close()
			}
			h.gw.CompareAndSwap(g, nil)
			h.reset()
			onChange(false)
			sleep(ctx, time.Second)
			continue
		}
		if h.udpSeen.Swap(false) {
			h.reset()
		}
		sleep(ctx, retry)
	}
}

// udpAllowed filters local chatter that means nothing on the server's side,
// and QUIC: inside a TCP tunnel, browsers are faster with TCP.
func udpAllowed(dst netip.AddrPort) bool {
	ip := dst.Addr().Unmap()
	return ip.Is4() && ip.IsGlobalUnicast() && !tunAddr4.Contains(ip) && ip.As4() != [4]byte{255, 255, 255, 255} && dst.Port() != 443
}
