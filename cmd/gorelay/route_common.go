package main

import "strings"

var tunnelInterfacePrefixes = []string{
	"tun", "tap", "utun",
	"wg",
	"gorelay",
	"nordlynx", "proton", "mullvad",
	"ipsec", "gre", "sit", "ip6tnl",
}

func isTunnelInterface(name string) bool {
	for _, p := range tunnelInterfacePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
