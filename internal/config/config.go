package config

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Config struct {
	HTTPListen  string   `json:"http"`
	SOCKSListen string   `json:"socks"`
	GoogleIP    string   `json:"google_ip"`
	FrontDomain string   `json:"front_domain"`
	ScriptIDs   []string `json:"script_ids"`
	AuthKey     string   `json:"auth_key"`
	LogLevel    string   `json:"log_level"`
	H2Conns     int      `json:"h2_conns"`

	WorkerURL       string `json:"worker_url"`
	TCPTunnelHosts  string `json:"tcp_tunnel_hosts"`
	HTTPTunnelHosts string `json:"http_tunnel_hosts"`
	RelayHosts      string `json:"relay_tunnel_hosts"`
	BypassSS        bool   `json:"bypass_ss"`

	Tunnel      bool   `json:"tunnel"`
	TunnelIP    string `json:"tunnel_ip"`
	TunnelName  string `json:"tunnel_name"`
	Passthrough bool   `json:"passthrough"`

	WorkingDir string `json:"working_dir"`
	LogFile    string `json:"log_file"`
}

const defaultConfigPath = "config.json"

func Parse() *Config {
	cfg := &Config{
		GoogleIP:    "216.239.38.120",
		FrontDomain: "www.google.com",
		LogLevel:    "info",
		H2Conns:     1,
		TunnelIP:    "198.18.0.1/15",
		WorkingDir:  DefaultWorkingDir(),
	}

	var (
		configPath      string
		httpListen      string
		socksListen     string
		googleIP        string
		frontDomain     string
		authKey         string
		logLevel        string
		h2Conns         int
		workerURL       string
		tcpTunnelHosts  string
		httpTunnelHosts string
		bypassSS        bool
		tunnel          bool
		tunnelIP        string
		tunnelName      string
		passthrough     bool
		relayHosts      string
		workingDir      string
		logFile         string
		scriptIDs       []string
	)

	flag.StringVar(&configPath, "config", defaultConfigPath, "JSON config file path (optional)")
	flag.StringVar(&httpListen, "http", "", "HTTP CONNECT listen address (default 0.0.0.0:8080 unless --tunnel is set)")
	flag.StringVar(&socksListen, "socks", "", "SOCKS5 listen address (e.g. 0.0.0.0:1080)")
	flag.StringVar(&googleIP, "google-ip", cfg.GoogleIP, "Google frontend IP")
	flag.StringVar(&frontDomain, "front-domain", cfg.FrontDomain, "TLS SNI")
	flag.StringVar(&authKey, "auth-key", "", "shared secret")
	flag.StringVar(&logLevel, "log-level", cfg.LogLevel, "log level")
	flag.IntVar(&h2Conns, "h2-conns", cfg.H2Conns, "parallel H2 connections")
	flag.StringVar(&workerURL, "worker-url", "", "Cloudflare Worker URL")
	flag.StringVar(&tcpTunnelHosts, "tcp-tunnel-hosts", "", "TCP-tunneled hosts (IPs, CIDR, suffixes)")
	flag.StringVar(&httpTunnelHosts, "http-tunnel-hosts", "", "HTTP-tunneled host suffixes")
	flag.BoolVar(&bypassSS, "bypass-ss", false, "bypass Google SafeSearch")
	flag.BoolVar(&tunnel, "tunnel", false, "device-wide TUN tunnel (requires root/admin)")
	flag.StringVar(&tunnelIP, "tunnel-ip", cfg.TunnelIP, "TUN device IP/prefix")
	flag.StringVar(&tunnelName, "tunnel-name", "", "TUN device name (auto if empty)")
	flag.BoolVar(&passthrough, "passthrough", false, "send unmatched hosts directly without any tunnel processing; only hosts in --tcp-tunnel-hosts, --http-tunnel-hosts, --relay-tunnel-hosts (and built-in sni-rewrite/direct lists) are handled by gorelay")
	flag.StringVar(&relayHosts, "relay-tunnel-hosts", "", "host suffixes that should go through the relay (extends the built-in default list; only consulted in --passthrough mode)")
	flag.StringVar(&workingDir, "working-dir", cfg.WorkingDir, "directory for CA, state, and other gorelay artifacts")
	flag.StringVar(&logFile, "log-file", "", "write logs to this file instead of stderr (~ expands to home)")

	flag.Func("script-id", "Apps Script Deployment ID, repeat for load balancing",
		func(v string) error {
			v = strings.TrimSpace(v)
			if v != "" {
				scriptIDs = append(scriptIDs, v)
			}
			return nil
		})

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "USAGE: %s [flags]\n\n", os.Args[0])
		fmt.Fprintln(os.Stderr,
			"Config sources merge in order: defaults < config file < flags.")
		fmt.Fprintln(os.Stderr,
			"auth-key and at least one script-id must be supplied by at least one source.")
		fmt.Fprintln(os.Stderr)
		flag.PrintDefaults()
	}
	flag.Parse()

	set := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })

	if data, err := os.ReadFile(configPath); err == nil {
		if err := json.Unmarshal(data, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "parsing %s: %v\n", configPath, err)
			os.Exit(2)
		}
	} else if !errors.Is(err, os.ErrNotExist) || set["config"] {
		fmt.Fprintf(os.Stderr, "reading %s: %v\n", configPath, err)
		os.Exit(2)
	}

	if set["http"] {
		cfg.HTTPListen = httpListen
	}
	if set["socks"] {
		cfg.SOCKSListen = socksListen
	}
	if set["google-ip"] {
		cfg.GoogleIP = googleIP
	}
	if set["front-domain"] {
		cfg.FrontDomain = frontDomain
	}
	if set["auth-key"] {
		cfg.AuthKey = authKey
	}
	if set["log-level"] {
		cfg.LogLevel = logLevel
	}
	if set["h2-conns"] {
		cfg.H2Conns = h2Conns
	}
	if set["worker-url"] {
		cfg.WorkerURL = workerURL
	}
	if set["tcp-tunnel-hosts"] {
		cfg.TCPTunnelHosts = tcpTunnelHosts
	}
	if set["http-tunnel-hosts"] {
		cfg.HTTPTunnelHosts = httpTunnelHosts
	}
	if set["bypass-ss"] {
		cfg.BypassSS = bypassSS
	}
	if set["tunnel"] {
		cfg.Tunnel = tunnel
	}
	if set["tunnel-ip"] {
		cfg.TunnelIP = tunnelIP
	}
	if set["tunnel-name"] {
		cfg.TunnelName = tunnelName
	}
	if set["passthrough"] {
		cfg.Passthrough = passthrough
	}
	if set["relay-tunnel-hosts"] {
		cfg.RelayHosts = relayHosts
	}
	if set["working-dir"] {
		cfg.WorkingDir = workingDir
	}
	if set["log-file"] {
		cfg.LogFile = logFile
	}
	if len(scriptIDs) > 0 {
		cfg.ScriptIDs = scriptIDs
	}

	cfg.WorkingDir = ExpandHome(cfg.WorkingDir)
	cfg.LogFile = ExpandHome(cfg.LogFile)
	cfg.WorkerURL = NormalizeWorkerURL(cfg.WorkerURL)

	if cfg.HTTPListen == "" && !set["http"] && !cfg.Tunnel {
		cfg.HTTPListen = "0.0.0.0:8080"
	}

	return cfg
}

func DefaultWorkingDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".gorelay"
	}
	return filepath.Join(home, ".gorelay")
}

func ExpandHome(p string) string {
	if p == "" || !strings.HasPrefix(p, "~") {
		return p
	}
	if p != "~" && !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, `~\`) {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	if p == "~" {
		return home
	}
	return filepath.Join(home, p[2:])
}

func NormalizeWorkerURL(u string) string {
	u = strings.TrimSpace(u)
	u = strings.TrimRight(u, "/")
	if u == "" {
		return ""
	}
	low := strings.ToLower(u)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return u
	}
	return "https://" + u
}
