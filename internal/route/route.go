package route

import (
	"net"
	"net/url"
	"strings"
)

type Mode int

const (
	ModeRelay Mode = iota
	ModeDirect
	ModeSNIRewrite
)

func (r Mode) String() string {
	switch r {
	case ModeDirect:
		return "direct"
	case ModeSNIRewrite:
		return "sni-rewrite"
	default:
		return "relay"
	}
}

var SNIRewriteSuffixes = []string{
	"youtube.com",
	"youtu.be",
	"youtube-nocookie.com",
	"ytimg.com",
	"ggpht.com",
	"gvt1.com",
	"gvt2.com",
	"doubleclick.net",
	"googlesyndication.com",
	"googleadservices.com",
	"google-analytics.com",
	"googletagmanager.com",
	"googletagservices.com",
	"fonts.googleapis.com",
}

var DirectGoogleSuffixes = []string{
	"google.com",
	"gstatic.com",
	"googleapis.com",
	"googleusercontent.com",
	"google.co",
	"goog",
	"withgoogle.com",
	"appspot.com",
}

var DefaultRelaySuffixes = []string{
	"googlevideo.com",
}

func Classify(host string) Mode {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if hostHasSuffix(h, SNIRewriteSuffixes) {
		return ModeSNIRewrite
	}
	if hostHasSuffix(h, DirectGoogleSuffixes) {
		return ModeDirect
	}
	return ModeRelay
}

func hostHasSuffix(host string, suffixes []string) bool {
	for _, s := range suffixes {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

type HostMatcher struct {
	exactIPs map[string]struct{}
	cidrs    []*net.IPNet
	suffixes []string
}

func ParseHostMatcher(raw string) *HostMatcher {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	m := &HostMatcher{exactIPs: make(map[string]struct{})}
	for _, e := range strings.Split(raw, ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if strings.Contains(e, "/") {
			if _, ipnet, err := net.ParseCIDR(e); err == nil {
				m.cidrs = append(m.cidrs, ipnet)
				continue
			}
		}
		if net.ParseIP(e) != nil {
			m.exactIPs[e] = struct{}{}
			continue
		}
		s := strings.ToLower(strings.TrimPrefix(e, "."))
		s = strings.TrimSuffix(s, ".")
		if s != "" {
			m.suffixes = append(m.suffixes, s)
		}
	}
	if len(m.exactIPs) == 0 && len(m.cidrs) == 0 && len(m.suffixes) == 0 {
		return nil
	}
	return m
}

func (m *HostMatcher) MatchesHost(host string) bool {
	if m == nil {
		return false
	}
	host = strings.TrimSuffix(host, ".")
	if ip := net.ParseIP(host); ip != nil {
		if _, ok := m.exactIPs[host]; ok {
			return true
		}
		for _, n := range m.cidrs {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	h := strings.ToLower(host)
	for _, suf := range m.suffixes {
		if h == suf || strings.HasSuffix(h, "."+suf) {
			return true
		}
	}
	return false
}

func (m *HostMatcher) MatchesURL(u string) bool {
	if m == nil {
		return false
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return false
	}
	return m.MatchesHost(parsed.Hostname())
}
