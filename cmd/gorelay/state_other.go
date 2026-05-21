//go:build !linux && !darwin

package main

func performStateCleanup(state *tunnelState) {}
