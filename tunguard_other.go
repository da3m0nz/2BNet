//go:build !darwin

package main

import tun "github.com/sagernet/sing-tun"

func guardTun(t tun.Tun) tun.Tun { return t }
