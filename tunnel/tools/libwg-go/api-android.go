/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2022 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

package main

// #cgo LDFLAGS: -llog
// #include <android/log.h>
import "C"

import (
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/ipc"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
)

type AndroidLogger struct {
	level C.int
	tag   *C.char
}

func cstring(s string) *C.char {
	b, err := unix.BytePtrFromString(s)
	if err != nil {
		b := [1]C.char{}
		return &b[0]
	}
	return (*C.char)(unsafe.Pointer(b))
}

func (l AndroidLogger) Printf(format string, args ...interface{}) {
	C.__android_log_write(l.level, l.tag, cstring(fmt.Sprintf(format, args...)))
}

type TunnelHandle struct {
	device *device.Device
	uapi   net.Listener
}

var tunnelHandles map[int32]TunnelHandle

func init() {
	tunnelHandles = make(map[int32]TunnelHandle)
	signals := make(chan os.Signal)
	signal.Notify(signals, unix.SIGUSR2)
	go func() {
		buf := make([]byte, os.Getpagesize())
		for {
			select {
			case <-signals:
				n := runtime.Stack(buf, true)
				if n == len(buf) {
					n--
				}
				buf[n] = 0
				C.__android_log_write(C.ANDROID_LOG_ERROR, cstring("WireGuard/GoBackend/Stacktrace"), (*C.char)(unsafe.Pointer(&buf[0])))
			}
		}
	}()
}

type reservedConfig struct {
	byEndpoint map[string][3]byte
	all        [][3]byte
}

type reservedBind struct {
	conn.Bind
	cfg *reservedConfig
}

func endpointKey(endpoint string) string {
	if addr, err := net.ResolveUDPAddr("udp", endpoint); err == nil {
		return addr.String()
	}
	return strings.TrimSpace(endpoint)
}

func parseReservedBytes(value string) ([3]byte, bool) {
	var reserved [3]byte
	parts := strings.Split(value, ",")
	if len(parts) != 3 {
		return reserved, false
	}
	for i, part := range parts {
		number, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || number < 0 || number > 255 {
			return reserved, false
		}
		reserved[i] = byte(number)
	}
	return reserved, true
}

func parseReservedSettings(settings string) (string, *reservedConfig) {
	cfg := &reservedConfig{byEndpoint: make(map[string][3]byte)}
	var currentEndpoint string
	var currentReserved *[3]byte
	sawReserved := false
	kept := make([]string, 0, strings.Count(settings, "\n")+1)

	finalize := func() {
		if currentReserved != nil {
			if currentEndpoint != "" {
				cfg.byEndpoint[endpointKey(currentEndpoint)] = *currentReserved
			}
			cfg.all = append(cfg.all, *currentReserved)
		}
		currentEndpoint = ""
		currentReserved = nil
	}

	for _, line := range strings.Split(settings, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			kept = append(kept, line)
			continue
		}
		key = strings.TrimSpace(key)
		switch key {
		case "public_key":
			finalize()
			kept = append(kept, line)
		case "endpoint":
			currentEndpoint = strings.TrimSpace(value)
			kept = append(kept, line)
		case "reserved":
			sawReserved = true
			if reserved, valid := parseReservedBytes(value); valid && reserved != [3]byte{} {
				currentReserved = &reserved
			}
		default:
			kept = append(kept, line)
		}
	}
	finalize()
	if !sawReserved {
		return settings, nil
	}
	stripped := strings.Join(kept, "\n") + "\n"
	if len(cfg.all) == 0 {
		return stripped, nil
	}
	return stripped, cfg
}

func (b *reservedBind) reservedFor(ep conn.Endpoint) ([3]byte, bool) {
	if ep != nil {
		if reserved, ok := b.cfg.byEndpoint[ep.DstToString()]; ok {
			return reserved, true
		}
	}
	if len(b.cfg.all) == 1 {
		return b.cfg.all[0], true
	}
	return [3]byte{}, false
}

func (b *reservedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.Bind.Open(port)
	if err != nil {
		return fns, actualPort, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		fn := fn
		wrapped[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := fn(packets, sizes, eps)
			for j := 0; j < n && j < len(packets) && j < len(sizes); j++ {
				if sizes[j] < 4 {
					continue
				}
				packet := packets[j]
				for _, reserved := range b.cfg.all {
					if packet[1] == reserved[0] && packet[2] == reserved[1] && packet[3] == reserved[2] {
						packet[1], packet[2], packet[3] = 0, 0, 0
						break
					}
				}
			}
			return n, err
		}
	}
	return wrapped, actualPort, nil
}

func (b *reservedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if reserved, ok := b.reservedFor(ep); ok {
		for _, buf := range bufs {
			if len(buf) >= 4 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0 {
				buf[1], buf[2], buf[3] = reserved[0], reserved[1], reserved[2]
			}
		}
	}
	return b.Bind.Send(bufs, ep)
}

func (b *reservedBind) PeekLookAtSocketFd4() (int, error) {
	if peek, ok := b.Bind.(conn.PeekLookAtSocketFd); ok {
		return peek.PeekLookAtSocketFd4()
	}
	return -1, errors.New("bind does not expose an IPv4 socket")
}

func (b *reservedBind) PeekLookAtSocketFd6() (int, error) {
	if peek, ok := b.Bind.(conn.PeekLookAtSocketFd); ok {
		return peek.PeekLookAtSocketFd6()
	}
	return -1, errors.New("bind does not expose an IPv6 socket")
}

//export wgTurnOn
func wgTurnOn(interfaceName string, tunFd int32, settings string) int32 {
	if cfgJSON, ok := masqueFromSettings(settings); ok {
		return masqueTurnOn(interfaceName, tunFd, cfgJSON)
	}
	tag := cstring("WireGuard/GoBackend/" + interfaceName)
	logger := &device.Logger{
		Verbosef: AndroidLogger{level: C.ANDROID_LOG_DEBUG, tag: tag}.Printf,
		Errorf:   AndroidLogger{level: C.ANDROID_LOG_ERROR, tag: tag}.Printf,
	}

	tunDevice, name, err := tun.CreateUnmonitoredTUNFromFD(int(tunFd))
	if err != nil {
		unix.Close(int(tunFd))
		logger.Errorf("CreateUnmonitoredTUNFromFD: %v", err)
		return -1
	}

	logger.Verbosef("Attaching to interface %v", name)
	settings, reservedCfg := parseReservedSettings(settings)
	var bind conn.Bind = conn.NewStdNetBind()
	if reservedCfg != nil {
		bind = &reservedBind{Bind: bind, cfg: reservedCfg}
		logger.Verbosef("reserved: %d value(s) configured for WARP", len(reservedCfg.all))
	}
	dev := device.NewDevice(tunDevice, bind, logger)

	err = dev.IpcSet(settings)
	if err != nil {
		unix.Close(int(tunFd))
		logger.Errorf("IpcSet: %v", err)
		return -1
	}
	dev.DisableSomeRoamingForBrokenMobileSemantics()

	var uapi net.Listener

	uapiFile, err := ipc.UAPIOpen(name)
	if err != nil {
		logger.Errorf("UAPIOpen: %v", err)
	} else {
		uapi, err = ipc.UAPIListen(name, uapiFile)
		if err != nil {
			uapiFile.Close()
			logger.Errorf("UAPIListen: %v", err)
		} else {
			go func() {
				for {
					conn, err := uapi.Accept()
					if err != nil {
						return
					}
					go dev.IpcHandle(conn)
				}
			}()
		}
	}

	err = dev.Up()
	if err != nil {
		logger.Errorf("Unable to bring up device: %v", err)
		uapiFile.Close()
		dev.Close()
		return -1
	}
	logger.Verbosef("Device started")

	var i int32
	for i = 0; i < math.MaxInt32; i++ {
		if _, exists := tunnelHandles[i]; !exists {
			break
		}
	}
	if i == math.MaxInt32 {
		logger.Errorf("Unable to find empty handle")
		uapiFile.Close()
		dev.Close()
		return -1
	}
	tunnelHandles[i] = TunnelHandle{device: dev, uapi: uapi}
	return i
}

//export wgTurnOff
func wgTurnOff(tunnelHandle int32) {
	if tunnelHandle < 0 {
		masqueTurnOff(tunnelHandle)
		return
	}
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return
	}
	delete(tunnelHandles, tunnelHandle)
	if handle.uapi != nil {
		handle.uapi.Close()
	}
	handle.device.Close()
}

//export wgGetSocketV4
func wgGetSocketV4(tunnelHandle int32) int32 {
	if tunnelHandle < 0 {
		return masqueSocketFd(tunnelHandle, false)
	}
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return -1
	}
	bind, _ := handle.device.Bind().(conn.PeekLookAtSocketFd)
	if bind == nil {
		return -1
	}
	fd, err := bind.PeekLookAtSocketFd4()
	if err != nil {
		return -1
	}
	return int32(fd)
}

//export wgGetSocketV6
func wgGetSocketV6(tunnelHandle int32) int32 {
	if tunnelHandle < 0 {
		return masqueSocketFd(tunnelHandle, true)
	}
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return -1
	}
	bind, _ := handle.device.Bind().(conn.PeekLookAtSocketFd)
	if bind == nil {
		return -1
	}
	fd, err := bind.PeekLookAtSocketFd6()
	if err != nil {
		return -1
	}
	return int32(fd)
}

//export wgGetConfig
func wgGetConfig(tunnelHandle int32) *C.char {
	if tunnelHandle < 0 {
		return masqueConfigDump(tunnelHandle)
	}
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return nil
	}
	settings, err := handle.device.IpcGet()
	if err != nil {
		return nil
	}
	return C.CString(settings)
}

//export wgVersion
func wgVersion() *C.char {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return C.CString("unknown")
	}
	for _, dep := range info.Deps {
		if dep.Path == "github.com/amnezia-vpn/amneziawg-go/v3" {
			parts := strings.Split(dep.Version, "-")
			if len(parts) == 3 && len(parts[2]) == 12 {
				return C.CString(parts[2][:7])
			}
			return C.CString(dep.Version)
		}
	}
	return C.CString("unknown")
}

func main() {}
