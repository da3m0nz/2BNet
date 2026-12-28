// Command internet plays the outside world in test/e2e.sh.
package main

import (
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "udp" {
		c, err := net.Dial("udp", os.Args[2])
		if err != nil {
			log.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		c.Write([]byte("hi"))
		if _, err := c.Read(make([]byte, 16)); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 6 && os.Args[1] == "link" {
		link(os.Args[2], os.Args[3], os.Args[4], os.Args[5])
	}
	if len(os.Args) == 3 && os.Args[1] == "udpwhoami" {
		c, err := net.Dial("udp", os.Args[2])
		if err != nil {
			log.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		c.Write([]byte("whoami"))
		b := make([]byte, 64)
		n, err := c.Read(b)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(string(b[:n]))
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "udppersist" {
		udpPersist(os.Args[2])
		return
	}
	if len(os.Args) == 4 && os.Args[1] == "udpload" {
		udpLoad(os.Args[2], os.Args[3])
		return
	}
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprintln(w, "from", host)
	})
	http.HandleFunc("/cdn-cgi/trace", func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprintf(w, "fl=1\nip=%s\nloc=XX\n", host)
	})
	http.HandleFunc("/list", func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		log.Println("list for", host)
		fmt.Fprint(w, "# a comment\nads.test\ntracker.test\ncom\nnot a domain\n")
	})
	http.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 20<<20)
		rng := rand.NewChaCha8([32]byte{})
		rng.Read(b)
		w.Write(b)
	})
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		n := q.Question[0]
		if n.Qtype == dns.TypeA {
			if n.Name == "metrics.site.test." { // a tracker behind an alias
				rr, _ := dns.NewRR(n.Name + " 60 IN CNAME x.tracker.test.")
				m.Answer = append(m.Answer, rr)
			}
			rr, _ := dns.NewRR(n.Name + " 60 IN A 203.0.113.80")
			m.Answer = append(m.Answer, rr)
		} else if n.Qtype == dns.TypeAAAA {
			rr, _ := dns.NewRR(n.Name + " 60 IN AAAA 2001:db8::80")
			m.Answer = append(m.Answer, rr)
		}
		w.WriteMsg(m)
	})
	for _, ip := range []string{"203.0.113.53", "10.9.0.1"} {
		for _, n := range []string{"udp", "tcp"} {
			go func() { log.Fatal(dns.ListenAndServe(ip+":53", n, h)) }()
		}
	}
	go serveSTUN("203.0.113.80:3478")
	go func() {
		pc, err := net.ListenPacket("udp", "203.0.113.80:9999")
		if err != nil {
			log.Fatal(err)
		}
		// The default buffer overflows in the load test and would lose packets.
		if rc, err := pc.(*net.UDPConn).SyscallConn(); err == nil {
			rc.Control(func(fd uintptr) { unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 8<<20) })
		}
		b := make([]byte, 65535)
		for {
			n, a, err := pc.ReadFrom(b)
			if err != nil {
				continue
			}
			if string(b[:n]) == "whoami" {
				pc.WriteTo([]byte(a.String()), a)
				continue
			}
			pc.WriteTo(b[:n], a)
		}
	}()
	go serveTLS("203.0.113.80:443")
	log.Fatal(http.ListenAndServe(":80", nil))
}
