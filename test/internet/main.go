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
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprintln(w, "from", host)
	})
	http.HandleFunc("/cdn-cgi/trace", func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprintf(w, "fl=1\nip=%s\nloc=XX\n", host)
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
			rr, _ := dns.NewRR(n.Name + " 60 IN A 203.0.113.80")
			m.Answer = append(m.Answer, rr)
		} else if n.Qtype == dns.TypeAAAA {
			rr, _ := dns.NewRR(n.Name + " 60 IN AAAA 2001:db8::80")
			m.Answer = append(m.Answer, rr)
		}
		w.WriteMsg(m)
	})
	for _, n := range []string{"udp", "tcp"} {
		go func() { log.Fatal(dns.ListenAndServe(":53", n, h)) }()
	}
	go func() {
		pc, err := net.ListenPacket("udp", "203.0.113.80:9999")
		if err != nil {
			log.Fatal(err)
		}
		b := make([]byte, 64)
		for {
			n, a, err := pc.ReadFrom(b)
			if err == nil {
				pc.WriteTo(b[:n], a)
			}
		}
	}()
	log.Fatal(http.ListenAndServe(":80", nil))
}
