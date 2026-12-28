package main

import (
	"bufio"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type hello struct {
	Token string `json:"token"`
}

// runHelper is the privileged process. If the app dies it keeps the tunnel and
// the kill switch as they are, and attaches to the app's next instance through
// the same session file.
func runHelper(sessionFile string) error {
	ctl := newController()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
	go func() {
		<-sig
		// Shutdown or an outside kill: keep blocking, but give DNS back.
		systemDNSRestore()
		os.Exit(1)
	}()
	lastSeen := time.Now()
	for {
		quit, err := serveApp(sessionFile, ctl)
		if quit {
			return nil
		}
		if err == nil {
			lastSeen = time.Now()
		}
		if ctl.snapshot().State == StateIdle && time.Since(lastSeen) > 20*time.Second {
			return nil
		}
		time.Sleep(time.Second)
	}
}

// serveApp handles one connection to the app. err is nil if it was authenticated.
func serveApp(sessionFile string, ctl *controller) (quit bool, err error) {
	s, err := readSession(sessionFile)
	if err != nil {
		return false, err
	}
	conn, err := net.DialTimeout("tcp4", s.Addr, 3*time.Second)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	enc, dec := json.NewEncoder(conn), json.NewDecoder(bufio.NewReader(conn))
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := enc.Encode(hello{s.HelperToken}); err != nil {
		return false, err
	}
	var h hello
	if err := dec.Decode(&h); err != nil {
		return false, err
	}
	if !sameToken(h.Token, s.AppToken) {
		return false, errors.New("app failed authentication")
	}
	conn.SetDeadline(time.Time{})

	var wmu sync.Mutex
	send := func() error {
		wmu.Lock()
		defer wmu.Unlock()
		conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		return enc.Encode(ctl.snapshot())
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for send() == nil {
			select {
			case <-t.C:
			case <-stop:
				return
			}
		}
		conn.Close()
	}()
	for {
		var cmd Command
		if dec.Decode(&cmd) != nil {
			return false, nil
		}
		switch cmd.Type {
		case "connect":
			if cmd.Connect != nil {
				ctl.connect(*cmd.Connect)
			}
		case "settings":
			if cmd.Settings != nil {
				ctl.applySettings(*cmd.Settings)
			}
		case "disconnect":
			ctl.disconnect()
		case "quit":
			ctl.disconnect()
			send()
			if ctl.snapshot().State == StateIdle {
				return true, nil
			}
		}
	}
}

func sameToken(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
