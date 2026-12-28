package main

import (
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestParseNetworksetup(t *testing.T) {
	got := parseServices("An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Old\nUSB 10/100 LAN\n")
	if !reflect.DeepEqual(got, []string{"Wi-Fi", "USB 10/100 LAN"}) {
		t.Fatal(got)
	}
	if s := parseDNSServers("There aren't any DNS Servers set on Wi-Fi.\n"); len(s) != 0 {
		t.Fatal(s)
	}
	if s := parseDNSServers("9.9.9.9\n2620:fe::fe\n"); len(s) != 2 {
		t.Fatal(s)
	}
}

// Changes the firewall and DNS of the machine, so it runs only in CI.
func TestSystemDarwin(t *testing.T) {
	if os.Getenv("BNET_SYSTEM_TEST") == "" {
		t.Skip("set BNET_SYSTEM_TEST=1 and run as root")
	}
	server := netip.MustParseAddrPort("192.0.2.1:22")
	os.MkdirAll(systemStateDir, 0o755)
	before, _ := run("", "/usr/sbin/networksetup", "-listallnetworkservices")
	svc := parseServices(before)[0]
	old, _ := run("", "/usr/sbin/networksetup", "-getdnsservers", svc)
	if err := systemDNSSet("1.1.1.1"); err != nil {
		t.Fatal(err)
	}
	if now, _ := run("", "/usr/sbin/networksetup", "-getdnsservers", svc); strings.TrimSpace(now) != "1.1.1.1" {
		t.Error("dns not set:", now)
	}
	systemDNSRestore()
	if now, _ := run("", "/usr/sbin/networksetup", "-getdnsservers", svc); now != old {
		t.Errorf("dns not restored: %q, was %q", now, old)
	}
	systemLeakTest(t, server)
}
