//go:build windows

package tunnel

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wintunDLL = windows.NewLazyDLL("wintun.dll")

	procWintunCreateAdapter        = wintunDLL.NewProc("WintunCreateAdapter")
	procWintunCloseAdapter         = wintunDLL.NewProc("WintunCloseAdapter")
	procWintunGetAdapterLUID       = wintunDLL.NewProc("WintunGetAdapterLUID")
	procWintunStartSession         = wintunDLL.NewProc("WintunStartSession")
	procWintunEndSession           = wintunDLL.NewProc("WintunEndSession")
	procWintunReceivePacket        = wintunDLL.NewProc("WintunReceivePacket")
	procWintunReleaseReceivePacket = wintunDLL.NewProc("WintunReleaseReceivePacket")
	procWintunAllocateSendPacket   = wintunDLL.NewProc("WintunAllocateSendPacket")
	procWintunSendPacket           = wintunDLL.NewProc("WintunSendPacket")
	procWintunGetReadWaitEvent     = wintunDLL.NewProc("WintunGetReadWaitEvent")
)

type wintunAdapter struct {
	handle uintptr
}

type wintunSession struct {
	handle    uintptr
	waitEvent windows.Handle
}

func wintunCreateAdapter(name string) (*wintunAdapter, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	typePtr, err := windows.UTF16PtrFromString("gorelay")
	if err != nil {
		return nil, err
	}
	h, _, callErr := procWintunCreateAdapter.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(typePtr)),
		0,
	)
	if h == 0 {
		return nil, fmt.Errorf("WintunCreateAdapter: %w", callErr)
	}
	return &wintunAdapter{handle: h}, nil
}

func (a *wintunAdapter) Close() {
	_, _, _ = procWintunCloseAdapter.Call(a.handle)
}

func (a *wintunAdapter) LUID() uint64 {
	var luid uint64
	_, _, _ = procWintunGetAdapterLUID.Call(a.handle, uintptr(unsafe.Pointer(&luid)))
	return luid
}

func (a *wintunAdapter) StartSession(capacity uint32) (*wintunSession, error) {
	h, _, callErr := procWintunStartSession.Call(a.handle, uintptr(capacity))
	if h == 0 {
		return nil, fmt.Errorf("WintunStartSession: %w", callErr)
	}
	eh, _, _ := procWintunGetReadWaitEvent.Call(h)
	return &wintunSession{handle: h, waitEvent: windows.Handle(eh)}, nil
}

func (s *wintunSession) End() {
	_, _, _ = procWintunEndSession.Call(s.handle)
}

func (s *wintunSession) ReceivePacket() ([]byte, error) {
	var size uint32
	pkt, _, callErr := procWintunReceivePacket.Call(s.handle, uintptr(unsafe.Pointer(&size)))
	if pkt == 0 {
		return nil, callErr
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(pkt)), size), nil
}

func (s *wintunSession) ReleaseReceivePacket(packet []byte) {
	if len(packet) == 0 {
		return
	}
	_, _, _ = procWintunReleaseReceivePacket.Call(s.handle, uintptr(unsafe.Pointer(&packet[0])))
}

func (s *wintunSession) AllocateSendPacket(size uint32) ([]byte, error) {
	pkt, _, callErr := procWintunAllocateSendPacket.Call(s.handle, uintptr(size))
	if pkt == 0 {
		return nil, callErr
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(pkt)), size), nil
}

func (s *wintunSession) SendPacket(packet []byte) {
	if len(packet) == 0 {
		return
	}
	_, _, _ = procWintunSendPacket.Call(s.handle, uintptr(unsafe.Pointer(&packet[0])))
}
