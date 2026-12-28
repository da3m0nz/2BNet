package main

import (
	"net/netip"
	"os"
	"testing"
)

// Changes the firewall of the machine, so it runs only in CI.
func TestSystemWindows(t *testing.T) {
	if os.Getenv("BNET_SYSTEM_TEST") == "" {
		t.Skip("set BNET_SYSTEM_TEST=1 and run as administrator")
	}
	os.MkdirAll(systemStateDir, 0o755)
	systemLeakTest(t, netip.MustParseAddrPort("192.0.2.1:22"))
}
