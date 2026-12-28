package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/zalando/go-keyring"
)

// Linux is supported only for development and the integration test.

const (
	tunNamePrefix  = "bnet"
	systemStateDir = "/var/lib/2BNet"
)

func nft(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %w: %s", err, out)
	}
	return nil
}

func killSwitchOn(t *tunDevice, server netip.AddrPort) error {
	tunRule := ""
	if t != nil {
		tunRule = fmt.Sprintf("oifname %q accept", t.name)
	}
	return nft(fmt.Sprintf(`
table inet bnet
delete table inet bnet
table inet bnet {
  set direct { type ipv4_addr; }
  chain out {
    type filter hook output priority 0; policy drop;
    oifname "lo" accept
    %s
    ip daddr %s tcp dport %d accept
    meta skuid 0 meta l4proto tcp ip daddr @direct accept
  }
}`, tunRule, server.Addr(), server.Port()))
}

func killSwitchOff() error { return nft("table inet bnet\ndelete table inet bnet") }

// directAllow opens the firewall for one address, for the helper only.
func directAllow(ip netip.Addr) error {
	return nft(fmt.Sprintf("add element inet bnet direct { %s }", ip))
}

func directClear() { nft("flush set inet bnet direct") }

func flushDNSCache() {}

func systemDNSSet(string) error { return nil }
func systemDNSRestore()         {}

func bootTime() time.Time { return time.Time{} }

func launchHelper(sessionFile string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		return exec.Command(exe, "--helper", sessionFile).Start()
	}
	return exec.Command("pkexec", exe, "--helper", sessionFile).Start()
}

func openUI(url string) error {
	if os.Getenv("BNET_PRINT_URL") != "" {
		fmt.Println(url)
		return nil
	}
	return exec.Command("xdg-open", url).Start()
}

func init() {
	if os.Getenv("BNET_TEST_KEYRING") != "" {
		keyring.MockInit() // CI has no desktop keyring
	}
}

func bindToInterface(fd uintptr, i net.Interface) error {
	return syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, i.Name)
}
