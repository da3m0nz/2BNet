package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/zalando/go-keyring"
)

// Profile is stored on disk. The password never is; it lives in the keychain
// under the profile's ID.
type Profile struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	DNS     string `json:"dns"`
	UDPOff  bool   `json:"udp_off,omitempty"`
	UDPPort int    `json:"udp_port,omitempty"` // 0: the default port
	HostKey string `json:"host_key,omitempty"`
	// LastIP is used when Host is a name and the kill switch blocks DNS.
	LastIP string `json:"last_ip,omitempty"`
}

// udpPort returns the relay's port, or 0 if the user turned UDP off.
func (p *Profile) udpPort() int {
	switch {
	case p.UDPOff:
		return 0
	case p.UDPPort == 0:
		return udpgwDefaultPort
	}
	return p.UDPPort
}

type profileStore struct {
	Active   string    `json:"active"`
	Profiles []Profile `json:"profiles"`
	Settings Settings  `json:"settings"`
}

func (s *profileStore) index(id string) int {
	return slices.IndexFunc(s.Profiles, func(p Profile) bool { return p.ID == id })
}

func (s *profileStore) get(id string) (Profile, bool) {
	if i := s.index(id); i >= 0 {
		return s.Profiles[i], true
	}
	return Profile{}, false
}

func (s *profileStore) clone() profileStore {
	return profileStore{s.Active, slices.Clone(s.Profiles), s.Settings}
}

func newProfileID() string { return rand.Text()[:12] }

func loadProfiles(dir string) (profileStore, error) {
	var s profileStore
	b, err := os.ReadFile(filepath.Join(dir, "profiles.json"))
	if errors.Is(err, os.ErrNotExist) {
		return migrateProfile(dir)
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("profiles.json: %w", err)
	}
	return s, nil
}

// migrateProfile imports the single profile of version 0.1.
func migrateProfile(dir string) (profileStore, error) {
	var s profileStore
	old := filepath.Join(dir, "profile.json")
	b, err := os.ReadFile(old)
	if err != nil {
		return s, nil
	}
	var p Profile
	if json.Unmarshal(b, &p) != nil || p.Host == "" {
		return s, nil
	}
	p.ID, p.Name = newProfileID(), p.Host
	s = profileStore{Active: p.ID, Profiles: []Profile{p}}
	account := fmt.Sprintf("%s@%s:%d", p.User, p.Host, p.Port)
	if pw, err := keyring.Get(keyringService, account); err == nil {
		if keyring.Set(keyringService, p.ID, pw) == nil {
			keyring.Delete(keyringService, account)
		}
	}
	if err := writeJSON(filepath.Join(dir, "profiles.json"), s); err != nil {
		return s, err
	}
	return s, os.Remove(old)
}

// ---- usage ----

const (
	usageKeepDays = 62
	dayFormat     = "2006-01-02"
)

type traffic struct {
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
}

// usageStore adds up traffic per profile and day. The helper reports counters
// that grow for the length of a session, so the last seen values are kept too:
// that way nothing is lost or counted twice if the app restarts mid-session.
type usageStore struct {
	Days    map[string]map[string]traffic `json:"days"` // profile ID, then day
	Session string                        `json:"session"`
	Seen    traffic                       `json:"seen"`

	dirty bool
}

func loadUsage(file string) *usageStore {
	u := &usageStore{}
	if b, err := os.ReadFile(file); err == nil {
		if json.Unmarshal(b, u) != nil {
			u = &usageStore{}
		}
	}
	if u.Days == nil {
		u.Days = map[string]map[string]traffic{}
	}
	return u
}

func (u *usageStore) add(profile, session string, t traffic, now time.Time) {
	if profile == "" || session == "" {
		return
	}
	if session != u.Session {
		u.Session, u.Seen = session, traffic{}
	}
	if t.Up < u.Seen.Up || t.Down < u.Seen.Down || t == u.Seen {
		return
	}
	days := u.Days[profile]
	if days == nil {
		days = map[string]traffic{}
		u.Days[profile] = days
	}
	key := now.Format(dayFormat)
	d := days[key]
	d.Up += t.Up - u.Seen.Up
	d.Down += t.Down - u.Seen.Down
	days[key] = d
	u.Seen, u.dirty = t, true
	oldest := now.AddDate(0, 0, -usageKeepDays).Format(dayFormat)
	for k := range days {
		if k < oldest {
			delete(days, k)
		}
	}
}

// sum returns today's traffic and that of the last 30 days.
func (u *usageStore) sum(profile string, now time.Time) (today, month traffic) {
	from := now.AddDate(0, 0, -29).Format(dayFormat)
	for k, d := range u.Days[profile] {
		if k >= from {
			month.Up += d.Up
			month.Down += d.Down
		}
	}
	return u.Days[profile][now.Format(dayFormat)], month
}
