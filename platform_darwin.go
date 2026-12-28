package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	tunNamePrefix  = "utun"
	systemStateDir = "/var/db/2BNet"

	// macOS's default ruleset evaluates every anchor under com.apple/, so the
	// main ruleset does not have to be changed.
	pfAnchor = "com.apple/250.2BNet"
	pfDirect = "bnet_direct" // table of addresses open to the helper
)

func run(stdin, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s: %w: %s", filepath.Base(name), err, strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

// pfRules is stateless on purpose: the SSH connection already exists when the
// rules load, and a stateful rule would not match its packets mid-stream.
func pfRules(tunName string, server netip.AddrPort) string {
	var b strings.Builder
	b.WriteString("table <" + pfDirect + "> persist\n")
	b.WriteString("pass quick on lo0 all no state\n")
	if tunName != "" {
		fmt.Fprintf(&b, "pass quick on %s all no state\n", tunName)
	}
	ip, port := server.Addr(), server.Port()
	fmt.Fprintf(&b, "pass out quick inet proto tcp from any to %s port %d no state\n", ip, port)
	fmt.Fprintf(&b, "pass in quick inet proto tcp from %s port %d to any no state\n", ip, port)
	b.WriteString("pass out quick inet proto udp from any port 68 to any port 67 no state\n")
	b.WriteString("pass in quick inet proto udp from any port 67 to any port 68 no state\n")
	b.WriteString("pass in quick inet proto icmp all icmp-type unreach no state\n")
	// Direct sites, for the helper only: other programs do not run as root.
	// Stateful, because "user" matches only the side that opens a connection.
	b.WriteString("pass out quick inet proto tcp from any to <" + pfDirect + "> user root flags S/SA keep state\n")
	b.WriteString("block drop quick all\n")
	return b.String()
}

func pfTokenFile() string { return filepath.Join(systemStateDir, "pf.token") }

func killSwitchOn(t *tunDevice, server netip.AddrPort) error {
	name := ""
	if t != nil {
		name = t.name
	}
	if _, err := run(pfRules(name, server), "/sbin/pfctl", "-a", pfAnchor, "-f", "-"); err != nil {
		return err
	}
	if _, err := run("", "/sbin/pfctl", "-a", pfAnchor, "-t", pfDirect, "-T", "flush"); err != nil {
		return err
	}
	if _, err := os.Stat(pfTokenFile()); err != nil || !pfEnabled() {
		out, err := run("", "/sbin/pfctl", "-E")
		if err != nil {
			return err
		}
		if _, token, ok := strings.Cut(out, "Token : "); ok {
			token, _, _ = strings.Cut(token, "\n")
			if err := os.WriteFile(pfTokenFile(), []byte(strings.TrimSpace(token)), 0o600); err != nil {
				return err
			}
		}
	}
	// A customised /etc/pf.conf may not evaluate our anchor. Refuse to claim
	// protection in that case.
	main, err := run("", "/sbin/pfctl", "-s", "rules")
	if err != nil {
		return err
	}
	if !strings.Contains(main, `anchor "com.apple/*"`) {
		return errors.New(`/etc/pf.conf does not load anchor "com.apple/*"`)
	}
	if !pfEnabled() {
		return errors.New("pf is not enabled")
	}
	// Connections opened before now may have states that bypass the rules.
	_, err = run("", "/sbin/pfctl", "-F", "states")
	return err
}

func pfEnabled() bool {
	out, err := run("", "/sbin/pfctl", "-s", "info")
	return err == nil && strings.Contains(out, "Status: Enabled")
}

func killSwitchOff() error {
	if _, err := run("", "/sbin/pfctl", "-a", pfAnchor, "-F", "rules"); err != nil {
		return err
	}
	if token, err := os.ReadFile(pfTokenFile()); err == nil {
		// Fails harmlessly if a reboot already released the token.
		run("", "/sbin/pfctl", "-X", string(token))
		os.Remove(pfTokenFile())
	}
	return nil
}

// directAllow opens the firewall for one address, for the helper only.
func directAllow(ip netip.Addr) error {
	_, err := run("", "/sbin/pfctl", "-a", pfAnchor, "-t", pfDirect, "-T", "add", ip.String())
	return err
}

func directClear() { run("", "/sbin/pfctl", "-a", pfAnchor, "-t", pfDirect, "-T", "flush") }

func flushDNSCache() {
	run("", "/usr/bin/dscacheutil", "-flushcache")
	run("", "/usr/bin/killall", "-HUP", "mDNSResponder")
}

func dnsBackupFile() string { return filepath.Join(systemStateDir, "dns-backup.json") }

// systemDNSSet points every network service at the tunnel's DNS server. The
// router's DNS is on the local network, which the tunnel does not cover.
func systemDNSSet(server string) error {
	if err := os.MkdirAll(systemStateDir, 0o755); err != nil {
		return err
	}
	backup := map[string][]string{}
	// A backup that is still here was never restored. It holds the real values.
	if b, err := os.ReadFile(dnsBackupFile()); err == nil {
		if err := json.Unmarshal(b, &backup); err != nil {
			return err
		}
	}
	out, err := run("", "/usr/sbin/networksetup", "-listallnetworkservices")
	if err != nil {
		return err
	}
	services := parseServices(out)
	for _, s := range services {
		if _, ok := backup[s]; ok {
			continue
		}
		cur, err := run("", "/usr/sbin/networksetup", "-getdnsservers", s)
		if err != nil {
			return err
		}
		backup[s] = parseDNSServers(cur)
	}
	if err := writeJSON(dnsBackupFile(), backup); err != nil {
		return err
	}
	for _, s := range services {
		if _, err := run("", "/usr/sbin/networksetup", "-setdnsservers", s, server); err != nil {
			return err
		}
	}
	return nil
}

func systemDNSRestore() {
	b, err := os.ReadFile(dnsBackupFile())
	if err != nil {
		return
	}
	backup := map[string][]string{}
	if json.Unmarshal(b, &backup) != nil {
		return
	}
	for s, servers := range backup {
		if len(servers) == 0 {
			servers = []string{"empty"}
		}
		run("", "/usr/sbin/networksetup", append([]string{"-setdnsservers", s}, servers...)...)
	}
	os.Remove(dnsBackupFile())
}

func parseServices(out string) []string {
	var r []string
	for i, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if i == 0 || l == "" || strings.HasPrefix(l, "*") { // header, disabled
			continue
		}
		r = append(r, l)
	}
	return r
}

func parseDNSServers(out string) []string {
	r := []string{}
	for _, l := range strings.Fields(out) {
		if _, err := netip.ParseAddr(l); err == nil {
			r = append(r, l)
		}
	}
	return r
}

func bootTime() time.Time {
	tv, err := unix.SysctlTimeval("kern.boottime")
	if err != nil {
		return time.Time{}
	}
	return time.Unix(tv.Unix())
}

func launchHelper(sessionFile string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	shell := fmt.Sprintf("%s --helper %s >/dev/null 2>&1 &", shellQuote(exe), shellQuote(sessionFile))
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	script := fmt.Sprintf(`do shell script "%s" with prompt "2BNet needs permission to create the VPN tunnel." with administrator privileges`, r.Replace(shell))
	_, err = run("", "/usr/bin/osascript", "-e", script)
	return err
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func openUI(url string) error {
	for _, app := range []string{"Google Chrome", "Microsoft Edge", "Brave Browser"} {
		if _, err := os.Stat("/Applications/" + app + ".app"); err == nil {
			if exec.Command("/usr/bin/open", "-na", app, "--args", "--app="+url, "--window-size=440,760").Run() == nil {
				return nil
			}
		}
	}
	return exec.Command("/usr/bin/open", url).Run()
}

func bindToInterface(fd uintptr, i net.Interface) error {
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, i.Index)
}
