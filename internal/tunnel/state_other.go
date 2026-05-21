//go:build !linux && !darwin && !freebsd && !windows

package tunnel

func performStateCleanup(state *tunnelState) {}
