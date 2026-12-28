package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

const tunNamePrefix = "2BNet"

var systemStateDir = filepath.Join(os.Getenv("ProgramData"), "2BNet")

var wfpSublayer = wf.SublayerID{Data1: 0x2b4e6574, Data2: 0x5a1c, Data3: 0x4d07, Data4: [8]byte{0x9f, 0x31, 0x6b, 0x0c, 0x52, 0xe8, 0x77, 0x01}}

const wfpMaxRules = 32

// Fixed IDs let a later process find and remove the rules of a crashed one.
func wfpRuleID(i int) wf.RuleID {
	return wf.RuleID{Data1: 0x2b4e6575, Data2: 0x5a1c, Data3: 0x4d07, Data4: [8]byte{0x9f, 0x31, 0x6b, 0x0c, 0x52, 0xe8, 0x77, byte(i)}}
}

// The session is not dynamic, so the rules outlive a crash of this process.
// They are not persistent either, so a reboot always clears them.
func wfpUpdate(add func(*wf.Session) error) error {
	directClear() // its rules live in the sublayer that is replaced here
	s, err := wf.New(&wf.Options{Name: "2BNet kill switch"})
	if err != nil {
		return err
	}
	defer s.Close()
	tx, err := s.BeginTransaction()
	if err != nil {
		return err
	}
	for i := range wfpMaxRules {
		if err := s.DeleteRule(wfpRuleID(i)); err != nil && !errors.Is(err, windows.Errno(windows.FWP_E_FILTER_NOT_FOUND)) {
			tx.Abort()
			return fmt.Errorf("delete rule: %w", err)
		}
	}
	if err := s.DeleteSublayer(wfpSublayer); err != nil && !errors.Is(err, windows.Errno(windows.FWP_E_SUBLAYER_NOT_FOUND)) {
		tx.Abort()
		return fmt.Errorf("delete sublayer: %w", err)
	}
	if add != nil {
		if err := add(s); err != nil {
			tx.Abort()
			return err
		}
	}
	return tx.Commit()
}

// ownAppID returns this program's name in firewall rules. Windows compares it
// as text with the file's real path, but a program may have been started by
// another one: a short name such as PROGRA~1, a link or a mapped drive. The
// rule would then never match, and the program could not reach the server.
func ownAppID() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	f, err := os.Open(exe)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(f.Fd()), &b[0], uint32(len(b)), 0)
	if err != nil {
		return "", err
	}
	path := windows.UTF16ToString(b[:n])
	if rest, ok := strings.CutPrefix(path, `\\?\UNC\`); ok {
		path = `\\` + rest
	}
	return wf.AppID(strings.TrimPrefix(path, `\\?\`))
}

func killSwitchOn(t *tunDevice, server netip.AddrPort) error {
	appID, err := ownAppID()
	if err != nil {
		return err
	}
	var luid uint64
	if t != nil {
		d, ok := t.dev.(interface{ LUID() uint64 })
		if !ok {
			return errors.New("tunnel adapter has no LUID")
		}
		luid = d.LUID()
	}
	return wfpUpdate(func(s *wf.Session) error {
		if err := s.AddSublayer(&wf.Sublayer{ID: wfpSublayer, Name: "2BNet kill switch", Weight: 0xffff}); err != nil {
			return err
		}
		n := 0
		rule := func(name string, layer wf.LayerID, weight uint64, action wf.Action, conds ...*wf.Match) error {
			if n >= wfpMaxRules {
				return errors.New("too many rules")
			}
			err := s.AddRule(&wf.Rule{
				ID: wfpRuleID(n), Name: "2BNet: " + name, Layer: layer, Sublayer: wfpSublayer,
				Weight: weight, Conditions: conds, Action: action,
			})
			n++
			if err != nil {
				return fmt.Errorf("add rule %q: %w", name, err)
			}
			return nil
		}
		for _, l := range []wf.LayerID{
			wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6,
			wf.LayerALEAuthRecvAcceptV4, wf.LayerALEAuthRecvAcceptV6,
		} {
			if err := rule("loopback", l, 1000, wf.ActionPermit,
				&wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: wf.ConditionFlagIsLoopback}); err != nil {
				return err
			}
			if luid != 0 {
				if err := rule("tunnel", l, 1000, wf.ActionPermit,
					&wf.Match{Field: wf.FieldIPLocalInterface, Op: wf.MatchTypeEqual, Value: luid}); err != nil {
					return err
				}
			}
			if err := rule("block all", l, 1, wf.ActionBlock); err != nil {
				return err
			}
		}
		if err := rule("ssh server", wf.LayerALEAuthConnectV4, 1000, wf.ActionPermit,
			&wf.Match{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: appID},
			&wf.Match{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: wf.IPProtoTCP},
			&wf.Match{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: server.Addr()},
			&wf.Match{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: server.Port()}); err != nil {
			return err
		}
		for _, l := range []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthRecvAcceptV4} {
			if err := rule("dhcp", l, 1000, wf.ActionPermit,
				&wf.Match{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: wf.IPProtoUDP},
				&wf.Match{Field: wf.FieldIPLocalPort, Op: wf.MatchTypeEqual, Value: uint16(68)},
				&wf.Match{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: uint16(67)}); err != nil {
				return err
			}
		}
		return nil
	})
}

func killSwitchOff() error { return wfpUpdate(nil) }

// The rules for direct sites belong to a dynamic session, so they disappear
// together with this process.
var direct struct {
	sync.Mutex
	s     *wf.Session
	appID string
	n     uint32
}

func directClear() {
	direct.Lock()
	defer direct.Unlock()
	if direct.s != nil {
		direct.s.Close()
		direct.s = nil
	}
}

// directAllow opens the firewall for one address, for this program only.
func directAllow(ip netip.Addr) error {
	direct.Lock()
	defer direct.Unlock()
	if direct.s == nil {
		var err error
		if direct.appID, err = ownAppID(); err != nil {
			return err
		}
		if direct.s, err = wf.New(&wf.Options{Name: "2BNet direct sites", Dynamic: true}); err != nil {
			return err
		}
	}
	direct.n++
	return direct.s.AddRule(&wf.Rule{
		ID:   wf.RuleID{Data1: 0x2b4e6576, Data2: 0x5a1c, Data3: 0x4d07, Data4: [8]byte(binary.BigEndian.AppendUint64(nil, uint64(direct.n)))},
		Name: "2BNet: direct site", Layer: wf.LayerALEAuthConnectV4, Sublayer: wfpSublayer,
		Weight: 1000, Action: wf.ActionPermit,
		Conditions: []*wf.Match{
			{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: direct.appID},
			{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: wf.IPProtoTCP},
			{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: ip},
		},
	})
}

func flushDNSCache() { exec.Command("ipconfig", "/flushdns").Run() }

// Windows takes DNS from the tunnel adapter, which sing-tun configures. The
// kill switch blocks queries through every other adapter.
func systemDNSSet(string) error { return nil }
func systemDNSRestore()         {}

func bootTime() time.Time { return time.Now().Add(-windows.DurationSinceBoot()) }

func launchHelper(sessionFile string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	args, err := windows.UTF16PtrFromString("--helper " + windows.EscapeArg(sessionFile))
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, file, args, nil, windows.SW_HIDE)
}

func openUI(url string) error {
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles"} {
		edge := filepath.Join(os.Getenv(env), `Microsoft\Edge\Application\msedge.exe`)
		if _, err := os.Stat(edge); err == nil {
			if exec.Command(edge, "--app="+url, "--window-size=440,760").Start() == nil {
				return nil
			}
		}
	}
	return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

func bindToInterface(fd uintptr, i net.Interface) error {
	const ipUnicastIf = 31 // takes the index in network byte order
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, int(int32(bits.ReverseBytes32(uint32(i.Index)))))
}
