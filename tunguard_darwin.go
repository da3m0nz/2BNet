package main

import (
	"net"
	"sync"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/link/qdisc/fifo"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	tun "github.com/sagernet/sing-tun"
)

// tunGuard refuses writes to a device that has been closed.
//
// On macOS sing-tun writes to the device by file descriptor number, without
// checking that it is still open. After closing, the system gives that number
// to the next socket, and a late packet, such as a pending DNS answer, would
// end up inside an unrelated connection.
type tunGuard struct {
	tun.GVisorTun
	mu     sync.Mutex // also keeps writes apart, because WritePacket reuses a buffer
	closed bool
}

func guardTun(t tun.Tun) tun.Tun {
	return &tunGuard{GVisorTun: t.(tun.GVisorTun)}
}

func (g *tunGuard) Close() error {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	return g.GVisorTun.Close()
}

func (g *tunGuard) WritePacket(pkt *stack.PacketBuffer) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return 0, net.ErrClosed
	}
	return g.GVisorTun.WritePacket(pkt)
}

func (g *tunGuard) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	ep, opts, err := g.GVisorTun.NewEndpoint()
	if err != nil {
		return nil, opts, err
	}
	guarded := &guardedEndpoint{ep, g}
	if opts.QDisc != nil { // it writes to the unguarded endpoint
		opts.QDisc.Close()
		opts.QDisc = fifo.New(guarded, 1, 1000)
	}
	return guarded, opts, nil
}

type guardedEndpoint struct {
	stack.LinkEndpoint
	g *tunGuard
}

func (e *guardedEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	e.g.mu.Lock()
	defer e.g.mu.Unlock()
	if e.g.closed {
		return 0, &tcpip.ErrClosedForSend{}
	}
	return e.LinkEndpoint.WritePackets(pkts)
}
