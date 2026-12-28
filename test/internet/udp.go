package main

import (
	"bytes"
	"encoding/binary"
	"log"
	"math/rand/v2"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// udpLoad echoes packets of different sizes over many sockets at once and
// checks that every socket gets back its own data.
func udpLoad(addr, count string) {
	n, err := strconv.Atoi(count)
	if err != nil {
		log.Fatal(err)
	}
	var wg sync.WaitGroup
	var lost atomic.Int64
	for i := range n {
		wg.Go(func() {
			c, err := net.Dial("udp", addr)
			if err != nil {
				log.Fatal(err)
			}
			defer c.Close()
			for round := range 3 {
				b := make([]byte, 8+rand.IntN(2900))
				for j := range b {
					b[j] = byte(i + j + round)
				}
				got := make([]byte, 4096)
				ok := false
				var errs []error
				start := time.Now()
				for range 5 { // UDP may lose packets
					c.Write(b)
					c.SetReadDeadline(time.Now().Add(2 * time.Second))
					for {
						m, err := c.Read(got)
						if err != nil {
							errs = append(errs, err)
							lost.Add(1)
							break
						}
						if bytes.Equal(got[:m], b) {
							ok = true
							break
						}
						if got[0]-byte(i) > 2 {
							log.Fatalf("socket %d received another socket's data", i)
						}
					}
					if ok {
						break
					}
				}
				if !ok {
					log.Fatalf("socket %d (%s) got no answer to %d bytes in round %d after %s: %v", i, c.LocalAddr(), len(b), round, time.Since(start), errs)
				}
			}
		})
	}
	wg.Wait()
	log.Printf("%d of %d packets resent", lost.Load(), 3*n)
}

// udpPersist keeps sending from one socket, as a game does, until an answer
// comes.
func udpPersist(addr string) {
	c, err := net.Dial("udp", addr)
	if err != nil {
		log.Fatal(err)
	}
	b := make([]byte, 64)
	for range 100 {
		c.Write([]byte("still here"))
		c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err := c.Read(b); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	log.Fatal("no answer")
}

func serveSTUN(addr string) {
	pc, err := net.ListenPacket("udp4", addr)
	if err != nil {
		log.Fatal(err)
	}
	b := make([]byte, 1500)
	for {
		n, a, err := pc.ReadFrom(b)
		if err != nil || n < 20 {
			continue
		}
		u := a.(*net.UDPAddr)
		r := []byte{1, 1, 0, 12}
		r = append(r, b[4:20]...)
		r = append(r, 0, 0x20, 0, 8, 0, 1)
		r = binary.BigEndian.AppendUint16(r, uint16(u.Port)^0x2112)
		r = binary.BigEndian.AppendUint32(r, binary.BigEndian.Uint32(u.IP.To4())^0x2112a442)
		pc.WriteTo(r, a)
	}
}
