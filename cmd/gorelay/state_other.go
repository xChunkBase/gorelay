//go:build !linux && !darwin && !freebsd

package main

func performStateCleanup(state *tunnelState) {}
