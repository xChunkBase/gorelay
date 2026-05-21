package route

import "strings"

var TunnelInterfacePrefixes = []string{
	"tun", "tap", "utun",
	"wg",
	"gorelay",
	"nordlynx", "proton", "mullvad",
	"ipsec", "gre", "sit", "ip6tnl",
}

func IsTunnelInterface(name string) bool {
	for _, p := range TunnelInterfacePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
