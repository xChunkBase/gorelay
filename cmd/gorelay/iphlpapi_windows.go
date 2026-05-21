//go:build windows

package main

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapiDLL = windows.NewLazyDLL("iphlpapi.dll")

	procInitializeUnicastIpAddressEntry = iphlpapiDLL.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIpAddressEntry     = iphlpapiDLL.NewProc("CreateUnicastIpAddressEntry")
	procConvertInterfaceLuidToIndex     = iphlpapiDLL.NewProc("ConvertInterfaceLuidToIndex")
)

func windowsConvertLuidToIndex(luid uint64) (uint32, error) {
	var idx uint32
	r1, _, _ := procConvertInterfaceLuidToIndex.Call(
		uintptr(unsafe.Pointer(&luid)),
		uintptr(unsafe.Pointer(&idx)),
	)
	if r1 != 0 {
		return 0, fmt.Errorf("ConvertInterfaceLuidToIndex: error %d", r1)
	}
	return idx, nil
}

func windowsAssignInterfaceAddr(luid uint64, addr [4]byte, prefixLen uint8) error {
	var row windows.MibUnicastIpAddressRow
	_, _, _ = procInitializeUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))

	row.InterfaceLuid = luid
	row.OnLinkPrefixLength = prefixLen

	raw := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address))
	raw.Family = windows.AF_INET
	raw.Addr = addr

	r1, _, _ := procCreateUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		return fmt.Errorf("CreateUnicastIpAddressEntry: error %d", r1)
	}
	return nil
}
