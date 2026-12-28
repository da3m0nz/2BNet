package main

import (
	"log"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// link joins two network namespaces with a pair of TAP devices. It replaces a
// veth pair on kernels that do not have veth.
func link(nsA, devA, nsB, devB string) {
	a, b := openTap(nsA, devA), openTap(nsB, devB)
	go pump(a, b)
	pump(b, a)
}

func openTap(ns, name string) int {
	runtime.LockOSThread() // never unlocked: the thread stays in the namespace
	f, err := os.Open("/run/netns/" + ns)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	if err := unix.Setns(int(f.Fd()), unix.CLONE_NEWNET); err != nil {
		log.Fatal("setns: ", err)
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR, 0)
	if err != nil {
		log.Fatal(err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		log.Fatal(err)
	}
	ifr.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		log.Fatal("TUNSETIFF: ", err)
	}
	return fd
}

func pump(from, to int) {
	b := make([]byte, 65536)
	for {
		n, err := unix.Read(from, b)
		if err != nil {
			if err == unix.EINTR || err == unix.EIO { // EIO: device is down
				continue
			}
			log.Fatal(err)
		}
		unix.Write(to, b[:n])
	}
}
