package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
)

const (
	tunMTU   = 9000
	protoTCP = 6
	protoUDP = 17
)

var (
	tunAddr4 = netip.MustParsePrefix("172.29.0.1/30")
	// Only used to pull IPv6 traffic into the tunnel, where it is rejected.
	tunAddr6 = netip.MustParsePrefix("fdfe:2b2b:2b2b::1/126")
)

// tunDevice is the virtual network card plus the user-space TCP/IP stack that
// turns its packets back into connections.
type tunDevice struct {
	dev    tun.Tun
	stack  tun.Stack
	name   string
	cancel context.CancelFunc
}

// openTun creates the device. No traffic enters it until start is called.
func openTun(server netip.Addr, dnsServer string, h *tunHandler) (*tunDevice, error) {
	log := logger.NOP()
	opts := tun.Options{
		Name:                     tun.CalculateInterfaceName(tunNamePrefix),
		Inet4Address:             []netip.Prefix{tunAddr4},
		Inet6Address:             []netip.Prefix{tunAddr6},
		MTU:                      tunMTU,
		AutoRoute:                true,
		DNSMode:                  tun.DNSModeNative,
		DNSAddress:               []netip.Addr{netip.MustParseAddr(dnsServer)},
		IPRoute2TableIndex:       tun.DefaultIPRoute2TableIndex,
		IPRoute2RuleIndex:        tun.DefaultIPRoute2RuleIndex,
		Inet4RouteExcludeAddress: []netip.Prefix{netip.PrefixFrom(server, 32)},
		InterfaceFinder:          control.NewDefaultInterfaceFinder(),
		InterfaceMonitor:         noMonitor{},
		Logger:                   log,
	}
	if !hasIPv6() {
		opts.Inet6Address = nil
	}
	dev, err := tun.New(opts)
	if err != nil && opts.Inet6Address != nil {
		// IPv6 may be disabled for new adapters. The kill switch blocks it anyway.
		opts.Inet6Address = nil
		opts.Name = tun.CalculateInterfaceName(tunNamePrefix)
		dev, err = tun.New(opts)
	}
	if err != nil {
		return nil, coded(errTun, err)
	}
	t := guardTun(dev)
	ctx, cancel := context.WithCancel(context.Background())
	st, err := tun.NewStack("gvisor", tun.StackOptions{
		Context:    ctx,
		Tun:        t,
		TunOptions: opts,
		UDPTimeout: time.Minute,
		// The relay ties each of its sockets to one remote address.
		UDPMapping:      tun.NATMappingAddressAndPortDependent,
		UDPFiltering:    tun.NATFilteringAddressAndPortDependent,
		Handler:         h,
		Logger:          log,
		InterfaceFinder: opts.InterfaceFinder,
	})
	if err != nil {
		cancel()
		t.Close()
		return nil, coded(errTun, err)
	}
	h.reset = st.ResetNetwork
	return &tunDevice{t, st, opts.Name, cancel}, nil
}

func hasIPv6() bool {
	c, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// start installs the routes and begins processing packets.
func (t *tunDevice) start() error {
	if err := t.stack.Start(); err != nil {
		return coded(errTun, err)
	}
	if err := t.dev.Start(); err != nil {
		return coded(errTun, err)
	}
	return nil
}

func (t *tunDevice) close() {
	t.cancel()
	t.stack.Close() // first, because its reader uses the device
	t.dev.Close()
}

// tunHandler decides what happens to each flow that enters the tunnel.
type tunHandler struct {
	dial     dialFunc
	dns      *tunnelDNS
	feat     *features
	up, down atomic.Uint64

	gw      atomic.Pointer[udpGateway] // nil: UDP is blocked
	udpSeen atomic.Bool                // the relay worked before and may come back

	physical atomic.Pointer[net.Interface] // carries the SSH connection

	// reset makes the stack ask JudgeFlow again about flows it already knows.
	// It remembers a verdict for as long as the program keeps sending.
	reset func()
}

func (h *tunHandler) JudgeFlow(network uint8, _, dst netip.AddrPort, _ []byte) tun.FlowVerdict {
	isDNS := dst.Port() == 53
	switch {
	case network == protoUDP && isDNS:
		return tun.FlowVerdict{Action: tun.ActionHijackDNS}
	case network == protoTCP && h.feat.refuseAddr(dst):
		return tun.FlowVerdict{Action: tun.ActionReject}
	case network == protoTCP && (isDNS || dst.Addr().Unmap().Is4()):
		return tun.FlowVerdict{Action: tun.ActionAccept}
	case network == protoUDP && udpAllowed(dst):
		if h.gw.Load() != nil {
			return tun.FlowVerdict{Action: tun.ActionAccept}
		}
		if h.udpSeen.Load() {
			// Reconnecting. Silence lets a call survive; an error would end it.
			return tun.FlowVerdict{Action: tun.ActionDrop}
		}
		return tun.FlowVerdict{Action: tun.ActionReject}
	case network == protoTCP, network == protoUDP:
		// Rejecting quickly makes programs fall back at once, for example
		// browsers from QUIC to TCP.
		return tun.FlowVerdict{Action: tun.ActionReject}
	}
	return tun.FlowVerdict{Action: tun.ActionDrop}
}

func (h *tunHandler) NewDNSPacket(payload []byte, _, dst M.Socksaddr, w N.PacketWriter) {
	payload = append([]byte(nil), payload...)
	go func() {
		if reply := h.dns.handleUDP(context.Background(), payload); reply != nil {
			_ = w.WritePacket(buf.As(reply), dst)
		}
	}()
}

func (h *tunHandler) NewConnectionEx(ctx context.Context, conn net.Conn, _, dst M.Socksaddr, onClose N.CloseHandlerFunc) {
	if dst.Port == 53 {
		h.dns.serveTCP(ctx, conn)
		return
	}
	if h.feat.maybeDirect(dst.Addr) {
		h.serveMaybeDirect(ctx, conn, dst)
		return
	}
	remote, err := h.dial(ctx, "tcp", dst.String())
	if err != nil {
		// Answers with a TCP reset, so the program sees "connection refused".
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	if err := N.ReportConnHandshakeSuccess(conn, remote); err != nil {
		remote.Close()
		conn.Close()
		return
	}
	relay(conn, remote, &h.up, &h.down)
}

func (h *tunHandler) useInterfaceOf(local net.Addr) {
	a, ok := local.(*net.TCPAddr)
	if !ok {
		return
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, x := range addrs {
			if n, ok := x.(*net.IPNet); ok && n.IP.Equal(a.IP) {
				h.physical.Store(&i)
				return
			}
		}
	}
	h.physical.Store(nil)
}

// serveMaybeDirect handles connections to an address that a direct site uses.
// Only if the connection itself names a direct site does it skip the tunnel.
func (h *tunHandler) serveMaybeDirect(ctx context.Context, conn net.Conn, dst M.Socksaddr) {
	// Accept first, because the program sends the name only after that.
	if err := N.ReportHandshakeSuccess(conn); err != nil {
		conn.Close()
		return
	}
	name, head := sniffName(conn)
	var remote net.Conn
	var direct bool
	if i := h.physical.Load(); i != nil && h.feat.isDirect(name) {
		dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		c, err := boundDialer(*i).DialContext(dctx, "tcp4", dst.String())
		cancel()
		if err == nil {
			remote, direct = c, true
		}
	}
	if remote == nil {
		c, err := h.dial(ctx, "tcp", dst.String())
		if err != nil {
			conn.Close()
			return
		}
		remote = c
	}
	up, down := &h.up, &h.down
	if direct { // not the server's traffic
		up, down = new(atomic.Uint64), new(atomic.Uint64)
	}
	if n, err := remote.Write(head); err != nil {
		remote.Close()
		conn.Close()
		return
	} else {
		up.Add(uint64(n))
	}
	relay(conn, remote, up, down)
}

func (h *tunHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, dst M.Socksaddr, _ N.CloseHandlerFunc) {
	defer conn.Close()
	g := h.gw.Load()
	if g == nil {
		return
	}
	f := g.open(dst.AddrPort(), func(b []byte) { _ = conn.WritePacket(buf.As(b), dst) }, func() { conn.Close() })
	defer g.release(f)
	for {
		b := buf.NewPacket()
		_, err := conn.ReadPacket(b)
		if err != nil {
			b.Release()
			return
		}
		g.send(f, b.Bytes()) // copies
		b.Release()
	}
}

type countWriter struct {
	io.Writer
	n *atomic.Uint64
}

func (w countWriter) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	w.n.Add(uint64(n))
	return n, err
}

// relay copies both ways and passes on half-closes.
func relay(local, remote net.Conn, up, down *atomic.Uint64) {
	defer local.Close()
	defer remote.Close()
	var wg sync.WaitGroup
	pipe := func(dst, src net.Conn, n *atomic.Uint64) {
		_, err := io.Copy(countWriter{dst, n}, src)
		cw, ok := dst.(interface{ CloseWrite() error })
		if err != nil || !ok || cw.CloseWrite() != nil {
			local.Close()
			remote.Close()
		}
	}
	wg.Go(func() { pipe(remote, local, up) })
	wg.Go(func() { pipe(local, remote, down) })
	wg.Wait()
}

// noMonitor satisfies sing-tun. The server's route exclusion follows the
// system's own default route, so interface changes need no tracking here.
type noMonitor struct{}

func (noMonitor) Start() error                         { return nil }
func (noMonitor) Close() error                         { return nil }
func (noMonitor) DefaultInterface() *control.Interface { return nil }
func (noMonitor) OverrideAndroidVPN() bool             { return false }
func (noMonitor) AndroidVPNEnabled() bool              { return false }
func (noMonitor) RegisterCallback(tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	return nil
}
func (noMonitor) UnregisterCallback(*list.Element[tun.DefaultInterfaceUpdateCallback]) {}
func (noMonitor) RegisterMyInterface(string)                                           {}
func (noMonitor) MyInterfaces() []string                                               { return nil }

var errStopped = errors.New("stopped")
