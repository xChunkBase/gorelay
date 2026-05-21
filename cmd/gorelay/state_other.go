//go:build !linux

package main

type tunnelState struct{}

func writeTunnelState(workingDir string, state tunnelState) error { return nil }
func readTunnelState(workingDir string) (*tunnelState, error)     { return nil, nil }
func deleteTunnelState(workingDir string) error                   { return nil }
func processAlive(pid int) bool                                   { return false }
func performStateCleanup(state *tunnelState)                      {}
