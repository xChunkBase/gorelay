package tunnel

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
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
	return filepath.Join(workingDir, "state.json")
}

func writeTunnelState(workingDir string, state tunnelState) error {
	if workingDir == "" {
		return errors.New("no writable state directory")
	}
	if err := os.MkdirAll(workingDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	final := filepath.Join(workingDir, "state.json")
	tmp := final + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, final)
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
