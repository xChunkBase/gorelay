//go:build windows

package tunnel

import (
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapiDLL = windows.NewLazyDLL("iphlpapi.dll")

	procInitializeUnicastIpAddressEntry = iphlpapiDLL.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIpAddressEntry     = iphlpapiDLL.NewProc("CreateUnicastIpAddressEntry")
	procConvertInterfaceLuidToIndex     = iphlpapiDLL.NewProc("ConvertInterfaceLuidToIndex")
	procConvertInterfaceIndexToLuid     = iphlpapiDLL.NewProc("ConvertInterfaceIndexToLuid")
	procInitializeIpForwardEntry        = iphlpapiDLL.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2           = iphlpapiDLL.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2           = iphlpapiDLL.NewProc("DeleteIpForwardEntry2")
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

func windowsConvertIndexToLuid(idx uint32) (uint64, error) {
	var luid uint64
	r1, _, _ := procConvertInterfaceIndexToLuid.Call(
		uintptr(idx),
		uintptr(unsafe.Pointer(&luid)),
	)
	if r1 != 0 {
		return 0, fmt.Errorf("ConvertInterfaceIndexToLuid: error %d", r1)
	}
	return luid, nil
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

func windowsAddRoute(luid uint64, dst netip.Addr, prefixLen uint8, gateway netip.Addr, metric uint32) error {
	var row windows.MibIpForwardRow2
	_, _, _ = procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))

	row.InterfaceLuid = luid
	row.DestinationPrefix.PrefixLength = prefixLen
	row.Metric = metric

	dst4 := dst.As4()
	dstRaw := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.DestinationPrefix.Prefix))
	dstRaw.Family = windows.AF_INET
	dstRaw.Addr = dst4

	if gateway.IsValid() {
		gw4 := gateway.As4()
		gwRaw := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
		gwRaw.Family = windows.AF_INET
		gwRaw.Addr = gw4
	}

	r1, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		return fmt.Errorf("CreateIpForwardEntry2: error %d", r1)
	}
	return nil
}

func windowsDelRoute(luid uint64, dst netip.Addr, prefixLen uint8) error {
	var row windows.MibIpForwardRow2
	_, _, _ = procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))

	row.InterfaceLuid = luid
	row.DestinationPrefix.PrefixLength = prefixLen

	dst4 := dst.As4()
	dstRaw := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.DestinationPrefix.Prefix))
	dstRaw.Family = windows.AF_INET
	dstRaw.Addr = dst4

	r1, _, _ := procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		return fmt.Errorf("DeleteIpForwardEntry2: error %d", r1)
	}
	return nil
}
