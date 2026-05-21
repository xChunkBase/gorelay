//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

type tunnelState struct {
	PID       int      `json:"pid"`
	TUNName   string   `json:"tun"`
	OrigIface string   `json:"orig_iface"`
	BypassIPs []string `json:"bypass_ips"`
}

func stateFilePath(workingDir string) string {
	if workingDir == "" {
		return ""
	}
	if err := os.MkdirAll(workingDir, 0o755); err != nil {
		return ""
	}
	return filepath.Join(workingDir, "state.json")
}

func writeTunnelState(workingDir string, state tunnelState) error {
	path := stateFilePath(workingDir)
	if path == "" {
		return errors.New("no writable state directory")
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func readTunnelState(workingDir string) (*tunnelState, error) {
	path := stateFilePath(workingDir)
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var state tunnelState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &state, nil
}

func deleteTunnelState(workingDir string) error {
	path := stateFilePath(workingDir)
	if path == "" {
		return nil
	}
	err := os.Remove(path)
	if err != nil && os.IsNotExist(err) {
		return nil
	}
	return err
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}

func performStateCleanup(state *tunnelState) {
	if state == nil {
		return
	}
	ifindex, err := ifIndexByName(state.OrigIface)
	if err != nil {
		slog.Debug("cleanup: original interface gone, routes likely auto-removed",
			"iface", state.OrigIface, "err", err)
		return
	}

	nl, err := netlinkSocket()
	if err != nil {
		slog.Warn("cleanup: netlink socket failed", "err", err)
		return
	}
	defer unix.Close(nl)

	for i, ipStr := range state.BypassIPs {
		ip, err := netip.ParseAddr(ipStr)
		if err != nil {
			continue
		}
		if err := netlinkDelHostRoute(nl, ip, ifindex, uint32(4000+i)); err != nil {
			slog.Debug("cleanup: bypass route delete failed",
				"ip", ip, "err", err)
		}
	}
}
