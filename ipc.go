package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// The program runs as two processes. The app (normal user) owns the UI, the
// profile and the keychain. The helper (administrator/root) owns the tunnel,
// the routes and the firewall. The helper dials the app over loopback and both
// sides prove they know the secret in the session file before anything else.

const (
	StateIdle         = "idle"         // no tunnel, network untouched
	StateConnecting   = "connecting"   // first connection attempt
	StateConnected    = "connected"    // tunnel up
	StateReconnecting = "reconnecting" // tunnel lost, kill switch holding
	StateBlocked      = "blocked"      // gave up, kill switch still holding
)

type Session struct {
	Addr        string `json:"addr"`         // where the app listens for the helper
	HelperToken string `json:"helper_token"` // sent by the helper
	AppToken    string `json:"app_token"`    // sent back by the app
}

type ConnectParams struct {
	Profile  string   `json:"profile"`
	IP       string   `json:"ip"` // Host, already resolved by the app
	Port     int      `json:"port"`
	User     string   `json:"user"`
	Password string   `json:"password"`
	HostKey  string   `json:"host_key"` // authorized_keys format, always required
	DNS      string   `json:"dns"`
	UDPPort  int      `json:"udp_port"` // port of badvpn-udpgw, 0: block UDP
	Settings Settings `json:"settings"`
}

type Command struct {
	Type     string         `json:"type"` // connect, disconnect, settings, quit
	Connect  *ConnectParams `json:"connect,omitempty"`
	Settings *Settings      `json:"settings,omitempty"`
}

type Status struct {
	State      string    `json:"state"`
	Error      string    `json:"error,omitempty"` // machine-readable code, see errors.go
	Detail     string    `json:"detail,omitempty"`
	Since      time.Time `json:"since"`
	Profile    string    `json:"profile"` // ID of the profile in use
	Session    string    `json:"session"` // changes with every connect command
	Up         uint64    `json:"up"`      // bytes since the session began
	Down       uint64    `json:"down"`
	UDP        bool      `json:"udp"`     // UDP works through the tunnel
	UpRate     uint64    `json:"up_rate"` // bytes per second
	DownRate   uint64    `json:"down_rate"`
	ServerPing int       `json:"server_ping"` // ms, -1 unknown
	NetPing    int       `json:"net_ping"`    // ms through the tunnel, -1 unknown
	ExitIP     string    `json:"exit_ip"`
	ExitLoc    string    `json:"exit_loc"`
	AdRules    int       `json:"ad_rules"` // size of the loaded ad list, 0: not loaded
	AdHits     uint64    `json:"ad_hits"`  // names refused in this session
}

func readSession(path string) (*Session, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := new(Session)
	return s, json.Unmarshal(b, s)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func configDir() (string, error) {
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	d = filepath.Join(d, "2BNet")
	return d, os.MkdirAll(d, 0o700)
}

// lockMarker exists while the kill switch may be active. The helper writes it
// to a system directory; the app only checks whether it is there.
func lockMarker() string { return filepath.Join(systemStateDir, "killswitch.on") }

func markLocked(on bool) error {
	if !on {
		err := os.Remove(lockMarker())
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(systemStateDir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(lockMarker(), nil, 0o644)
}

func isLocked() bool {
	fi, err := os.Stat(lockMarker())
	// The firewall rules do not survive a reboot, so an older marker is stale.
	return err == nil && fi.ModTime().After(bootTime())
}
