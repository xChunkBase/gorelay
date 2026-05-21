//go:build !linux && !darwin && !freebsd && !windows

package main

func performStateCleanup(state *tunnelState) {}
