package main

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/tailscale/wf"
)

// Changes the firewall of the machine, so it runs only in CI.
func TestSystemWindows(t *testing.T) {
	if os.Getenv("BNET_SYSTEM_TEST") == "" {
		t.Skip("set BNET_SYSTEM_TEST=1 and run as administrator")
	}
	os.MkdirAll(systemStateDir, 0o755)
	exe, _ := os.Executable()
	asStarted, _ := wf.AppID(exe)
	real, err := ownAppID()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("started as %q, firewall name %q, real %q", exe, clean(asStarted), clean(real))
	systemLeakTest(t, netip.MustParseAddrPort("8.8.4.4:443"))
}

// clean makes the UTF-16 bytes of a firewall name readable.
func clean(s string) string { return strings.ReplaceAll(s, "\x00", "") }
