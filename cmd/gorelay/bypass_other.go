//go:build !linux && !darwin && !freebsd && !windows

package main

import "net"

func setBypassInterface(name string)    {}
func clearBypassInterface()             {}
func applyBypassControl(d *net.Dialer)  {}
