/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 n!port. All Rights Reserved.
 */

package main

// #cgo LDFLAGS: -llog
// #include <android/log.h>
// #include <stdlib.h>
import "C"

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Diniboy1123/usque/api"
	usqueconfig "github.com/Diniboy1123/usque/config"
	internal "github.com/Diniboy1123/usque/usqueinternal"
	"github.com/Diniboy1123/usque/models"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
)

// androidLogWriter forwards the standard library logger (used by usque) to
// logcat so tunnel diagnostics show up in the app's log screen.
type androidLogWriter struct{}

func (androidLogWriter) Write(p []byte) (int, error) {
	AndroidLogger{level: C.ANDROID_LOG_INFO, tag: cstring("WireGuard/GoBackend/MASQUE")}.
		Printf("%s", strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// masqueSession holds the state of a MASQUE (Connect-IP over QUIC) tunnel.
// MASQUE handles use negative values so they can never collide with the
// WireGuard handles stored in tunnelHandles.
type syscallConner interface {
	SyscallConn() (syscall.RawConn, error)
}

type masqueSession struct {
	cfg       usqueconfig.Config
	udpConn   net.PacketConn
	tcpFD     int
	tcpConn   net.Conn
	udpIsV4   bool
	tunDev    tun.Device
	ctx       context.Context
	cancel    context.CancelFunc
	connected atomic.Bool
	phase     atomic.Value // string
	lastErr   atomic.Value // string
}

var masqueSessions = map[int32]*masqueSession{}
var masqueLock sync.Mutex

// masqueFromSettings extracts the base64-encoded MASQUE config from the
// userspace settings string produced by the Java layer.
func masqueFromSettings(settings string) (string, bool) {
	for _, line := range strings.Split(settings, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "masque" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
		if err != nil || len(raw) == 0 {
			return "", false
		}
		return string(raw), true
	}
	return "", false
}

func masqueLogger(interfaceName string) *device.Logger {
	tag := cstring("WireGuard/GoBackend/" + interfaceName)
	// Some OEM ROMs (e.g. vivo) drop app DEBUG logs from logcat, so masque
	// diagnostics are emitted at INFO/WARN to stay visible in the log screen.
	return &device.Logger{
		Verbosef: AndroidLogger{level: C.ANDROID_LOG_INFO, tag: tag}.Printf,
		Errorf:   AndroidLogger{level: C.ANDROID_LOG_WARN, tag: tag}.Printf,
	}
}

// masqueTurnOn prepares (but does not start) a MASQUE session: it creates the
// TUN device from the given fd and the UDP socket that will carry QUIC. The
// socket is handed back to Java through wgGetSocketV4/V6 so VpnService.protect()
// can be applied before any packet leaves the device; wgStart() then begins.
func masqueTurnOn(interfaceName string, tunFd int32, cfgJSON string) int32 {
	log := masqueLogger(interfaceName)

	var cfg usqueconfig.Config
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		log.Errorf("masque: invalid config: %v", err)
		unix.Close(int(tunFd))
		return -1
	}

	tunDevice, name, err := tun.CreateUnmonitoredTUNFromFD(int(tunFd))
	if err != nil {
		log.Errorf("masque: CreateUnmonitoredTUNFromFD: %v", err)
		unix.Close(int(tunFd))
		return -1
	}
	log.Verbosef("masque: attaching to interface %v", name)

	ip := net.ParseIP(cfg.EndpointV4)
	udpIsV4 := ip != nil
	if !udpIsV4 {
		ip = net.ParseIP(cfg.EndpointV6)
	}
	if ip == nil {
		log.Errorf("masque: no usable endpoint in config")
		_ = tunDevice.Close()
		return -1
	}

	// A tunnel torn down just before this one may still have Go finalizers
	// pending; if one fires after our socket reuses its fd number, the socket
	// is killed (connect fails with ENOTSOCK). Drain them before allocating
	// ours; the H2 socket additionally keeps a private duplicate.
	runtime.GC()
	time.Sleep(30 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	sess := &masqueSession{
		cfg:     cfg,
		tcpFD:   -1,
		udpIsV4: udpIsV4,
		tunDev:  tunDevice,
		ctx:     ctx,
		cancel:  cancel,
	}

	if cfg.Transport == "h2" {
		// HTTP/2 mode: an unconnected TCP socket. It is returned to Java for
		// VpnService.protect() and only connected later, in wgStart.
		domain := unix.AF_INET
		if !udpIsV4 {
			domain = unix.AF_INET6
		}
		rawFD, err := unix.Socket(domain, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			log.Errorf("masque: tcp socket: %v", err)
			_ = tunDevice.Close()
			return -1
		}
		fd, err := unix.Dup(rawFD)
		unix.Close(rawFD)
		if err != nil {
			log.Errorf("masque: dup socket: %v", err)
			_ = tunDevice.Close()
			return -1
		}
		unix.CloseOnExec(fd)
		if err := unix.SetNonblock(fd, true); err != nil {
			unix.Close(fd)
			log.Errorf("masque: set nonblock: %v", err)
			_ = tunDevice.Close()
			return -1
		}
		sess.tcpFD = fd
		log.Verbosef("masque: tcp socket prepared fd=%d", fd)
	} else {
		var conn net.PacketConn
		if udpIsV4 {
			conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		} else {
			conn, err = net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6zero, Port: 0})
		}
		if err != nil {
			log.Errorf("masque: udp socket: %v", err)
			_ = tunDevice.Close()
			return -1
		}
		sess.udpConn = conn
	}

	masqueLock.Lock()
	var handle int32
	// Start at -2: Java treats -1 as the wgTurnOn failure sentinel.
	for handle = -2; handle > -1<<31; handle-- {
		if _, exists := masqueSessions[handle]; !exists {
			break
		}
	}
	if handle <= -1<<31 {
		masqueLock.Unlock()
		log.Errorf("masque: no free handles")
		cancel()
		if sess.udpConn != nil {
			_ = sess.udpConn.Close()
		}
		if sess.tcpFD >= 0 {
			unix.Close(sess.tcpFD)
		}
		_ = tunDevice.Close()
		return -1
	}
	masqueSessions[handle] = sess
	masqueLock.Unlock()

	sess.setPhase("prepared")
	log.Verbosef("masque: session prepared (endpoint %s, socket ready for protect)", masqueEndpoint(cfg))
	return handle
}

func masqueEndpoint(cfg usqueconfig.Config) string {
	if cfg.Transport == "h2" {
		return h2EndpointIP(cfg).String() + ":443"
	}
	if cfg.EndpointV4 != "" {
		return cfg.EndpointV4 + ":443"
	}
	return "[" + cfg.EndpointV6 + "]:443"
}

// h2EndpointIP returns the TCP endpoint IP for HTTP/2 mode.
func h2EndpointIP(cfg usqueconfig.Config) net.IP {
	if ip := net.ParseIP(cfg.EndpointH2V4); ip != nil {
		return ip
	}
	if ip := net.ParseIP(cfg.EndpointV4); ip != nil {
		return ip
	}
	if ip := net.ParseIP(cfg.EndpointH2V6); ip != nil {
		return ip
	}
	return net.ParseIP(cfg.EndpointV6)
}

// connectMasqueTCP performs a non-blocking connect on the pre-created,
// already-protected TCP socket and wraps it for use by the HTTP/2 transport.
func connectMasqueTCP(sess *masqueSession) (net.Conn, error) {
	fd := sess.tcpFD
	if fd < 0 {
		return nil, fmt.Errorf("no tcp socket")
	}
	ip := h2EndpointIP(sess.cfg)
	if ip == nil {
		return nil, fmt.Errorf("no h2 endpoint in config")
	}
	var sa unix.Sockaddr
	if sess.udpIsV4 {
		sa4 := &unix.SockaddrInet4{Port: 443}
		copy(sa4.Addr[:], ip.To4())
		sa = sa4
	} else {
		sa6 := &unix.SockaddrInet6{Port: 443}
		copy(sa6.Addr[:], ip.To16())
		sa = sa6
	}
	if err := unix.Connect(fd, sa); err != nil && err != unix.EINPROGRESS {
		return nil, fmt.Errorf("connect: %w (%s)", err, fdInfo(fd))
	}
	pollFds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	for {
		n, err := unix.Poll(pollFds, 10000)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("poll: %w", err)
		}
		if n == 0 {
			return nil, fmt.Errorf("connect timeout")
		}
		break
	}
	soErr, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
	if err != nil {
		return nil, fmt.Errorf("getsockopt: %w (%s)", err, fdInfo(fd))
	}
	if soErr != 0 {
		return nil, fmt.Errorf("connect: %v (%s)", unix.Errno(soErr), fdInfo(fd))
	}
	f := os.NewFile(uintptr(fd), "masque-h2")
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("fileconn: %w", err)
	}
	sess.tcpFD = -1 // ownership moved to conn
	sess.tcpConn = conn
	return conn, nil
}

// wgStart launches the MASQUE maintenance loop for a prepared session. For
// WireGuard handles it is a no-op (the device is already up).
//
//export wgStart
func wgStart(tunnelHandle int32) {
	if tunnelHandle >= 0 {
		return
	}
	masqueLock.Lock()
	sess := masqueSessions[tunnelHandle]
	masqueLock.Unlock()
	if sess == nil {
		return
	}
	// Make usque's log output visible in the app's log screen.
	log.SetOutput(&androidLogWriter{})
	log.SetFlags(log.LstdFlags)
	go maintainMasque(sess)
}

func maintainMasque(sess *masqueSession) {
	log := masqueLogger("MASQUE")
	cfg := sess.cfg
	sess.setPhase("connecting")

	privKey, err := cfg.GetEcPrivateKey()
	if err != nil {
		log.Errorf("masque: private key: %v", err)
		sess.setLastError("private key: " + err.Error())
		return
	}
	peerPubKey, err := cfg.GetEcEndpointPublicKey()
	if err != nil {
		log.Errorf("masque: endpoint public key: %v", err)
		sess.setLastError("endpoint public key: " + err.Error())
		return
	}
	cert, err := internal.GenerateCert(privKey, &privKey.PublicKey)
	if err != nil {
		log.Errorf("masque: client cert: %v", err)
		sess.setLastError("client cert: " + err.Error())
		return
	}
	tlsConfig, err := api.PrepareTlsConfig(privKey, peerPubKey, cert, internal.ConnectSNI, false)
	if err != nil {
		log.Errorf("masque: tls config: %v", err)
		sess.setLastError("tls config: " + err.Error())
		return
	}

	var endpoint net.Addr
	if sess.udpIsV4 {
		endpoint = &net.UDPAddr{IP: net.ParseIP(cfg.EndpointV4), Port: 443}
	} else {
		endpoint = &net.UDPAddr{IP: net.ParseIP(cfg.EndpointV6), Port: 443}
	}

	useHTTP2 := cfg.Transport == "h2"
	var streamConn net.Conn
	if useHTTP2 {
		endpoint = &net.TCPAddr{IP: h2EndpointIP(cfg), Port: 443}
		streamConn, err = connectMasqueTCP(sess)
		if err != nil {
			log.Errorf("masque: tcp connect: %v", err)
			sess.setLastError("tcp connect: " + err.Error())
			return
		}
	}

	log.Verbosef("masque: starting tunnel to %s (h2=%v)", endpoint, useHTTP2)
	api.MaintainTunnel(sess.ctx, api.MaintainTunnelConfig{
		TLSConfig:         tlsConfig,
		KeepalivePeriod:   15 * time.Second,
		InitialPacketSize: 1280,
		Endpoint:          endpoint,
		Device:            api.NewNetstackAdapter(sess.tunDev),
		MTU:               1280,
		ReconnectDelay:    5 * time.Second,
		AlwaysReconnect:   true,
		UseHTTP2:          useHTTP2,
		PacketConn:        sess.udpConn,
		StreamConn:        streamConn,
		OnStateChange: func(ok bool) {
			sess.connected.Store(ok)
			if ok {
				sess.setPhase("connected")
				sess.setLastError("")
				log.Verbosef("masque: connected")
			} else {
				sess.setPhase("disconnected")
				log.Verbosef("masque: disconnected")
			}
		},
	})
	sess.setPhase("exited")
	log.Verbosef("masque: maintenance loop exited")
}

func (sess *masqueSession) setPhase(p string)     { sess.phase.Store(p) }
func (sess *masqueSession) setLastError(e string) { sess.lastErr.Store(e) }

func (sess *masqueSession) statusString() string {
	phase, _ := sess.phase.Load().(string)
	lastErr, _ := sess.lastErr.Load().(string)
	return fmt.Sprintf("connected=%t phase=%s lastErr=%s tcpFD=%d",
		sess.connected.Load(), phase, lastErr, sess.tcpFD)
}

// wgMasqueStatus returns a one-line session status for Java-side logging.
//
//export wgMasqueStatus
func wgMasqueStatus(tunnelHandle int32) *C.char {
	sess := masqueLookup(tunnelHandle)
	if sess == nil {
		return C.CString("no session")
	}
	return C.CString(sess.statusString())
}

// fdInfo describes what an fd currently points at, for diagnostics.
func fdInfo(fd int) string {
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
		return fmt.Sprintf("fd %d: fcntl: %v", fd, err)
	}
	link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return fmt.Sprintf("fd %d: open (link: %v)", fd, err)
	}
	return fmt.Sprintf("fd %d -> %s", fd, link)
}

func masqueLookup(handle int32) *masqueSession {
	masqueLock.Lock()
	defer masqueLock.Unlock()
	return masqueSessions[handle]
}

// masqueSocketFd returns the QUIC socket fd for protect(), or -1.
func masqueSocketFd(handle int32, wantV6 bool) int32 {
	sess := masqueLookup(handle)
	if sess == nil || sess.udpIsV4 == wantV6 {
		return -1
	}
	if sess.tcpFD >= 0 {
		return int32(sess.tcpFD)
	}
	if sess.udpConn == nil {
		return -1
	}
	sysConn, ok := sess.udpConn.(syscallConner)
	if !ok {
		return -1
	}
	raw, err := sysConn.SyscallConn()
	if err != nil {
		return -1
	}
	var fd int32 = -1
	if err := raw.Control(func(f uintptr) { fd = int32(f) }); err != nil {
		return -1
	}
	return fd
}

// masqueConfigDump synthesizes a UAPI-style dump so the Java handshake
// watchdog and statistics keep working unchanged.
func masqueConfigDump(handle int32) *C.char {
	sess := masqueLookup(handle)
	if sess == nil {
		return nil
	}
	handshake := int64(0)
	if sess.connected.Load() {
		handshake = time.Now().Unix()
	}
	dump := fmt.Sprintf(
		"public_key=%s\nlast_handshake_time_sec=%d\nlast_handshake_time_nsec=0\nrx_bytes=0\ntx_bytes=0\n",
		strings.Repeat("00", 32), handshake)
	return C.CString(dump)
}

func masqueTurnOff(handle int32) {
	sess := masqueLookup(handle)
	if sess == nil {
		return
	}
	masqueLogger("MASQUE").Verbosef("masque: session closed (handle %d)", handle)
	masqueLock.Lock()
	delete(masqueSessions, handle)
	masqueLock.Unlock()
	sess.cancel()
	if sess.udpConn != nil {
		_ = sess.udpConn.Close()
	}
	if sess.tcpConn != nil {
		_ = sess.tcpConn.Close()
	}
	if sess.tcpFD >= 0 {
		unix.Close(sess.tcpFD)
	}
	_ = sess.tunDev.Close()
}

// masqueDiag probes the network step by step so a hang can be pinpointed
// from logcat: DNS -> HTTPS by IP -> HTTPS by name.
func masqueDiag(log *device.Logger) {
	start := time.Now()
	addrs, err := net.LookupHost("api.cloudflareclient.com")
	if err != nil {
		log.Errorf("diag: dns lookup failed after %v: %v", time.Since(start).Round(time.Millisecond), err)
	} else {
		log.Verbosef("diag: dns ok %v in %v", addrs, time.Since(start).Round(time.Millisecond))
	}

	probe := func(name, url string) {
		t := time.Now()
		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Get(url)
		if err != nil {
			log.Errorf("diag: %s FAILED after %v: %v", name, time.Since(t).Round(time.Millisecond), err)
			return
		}
		resp.Body.Close()
		log.Verbosef("diag: %s ok status=%d in %v", name, resp.StatusCode, time.Since(t).Round(time.Millisecond))
	}
	probe("https-by-ip", "https://1.1.1.1/cdn-cgi/trace")
	probe("https-by-name", "https://api.cloudflareclient.com/")
}

// wgMasqueRegister registers a fresh WARP account for MASQUE, enrolls a
// P-256 device key and returns the resulting config as JSON (NULL on error).
//
//export wgMasqueRegister
func wgMasqueRegister() *C.char {
	lg := masqueLogger("MASQUE")
	// Route the standard library logger (used throughout usque) to logcat so
	// tunnel diagnostics stay visible in the app's log screen.
	log.SetOutput(&androidLogWriter{})
	log.SetFlags(log.LstdFlags)
	masqueDiag(lg)
	// On failure return "error: <reason>" so the UI can show the real cause;
	// on success the result is the config JSON (which starts with '{').
	fail := func(format string, args ...interface{}) *C.char {
		msg := fmt.Sprintf(format, args...)
		lg.Errorf("register: %s", msg)
		return C.CString("error: " + msg)
	}
	var account *models.AccountData
	var err error
	for attempt := 1; attempt <= 2; attempt++ {
		account, err = api.Register(internal.DefaultModel, internal.DefaultLocale, "", true)
		if err == nil {
			break
		}
		lg.Errorf("register attempt %d failed: %v", attempt, err)
		if attempt < 2 {
			time.Sleep(2 * time.Second)
		}
	}
	if err != nil {
		return fail("account registration: %v", err)
	}
	privKey, pubKey, err := internal.GenerateEcKeyPairFor(internal.KeyTypeMasque)
	if err != nil {
		return fail("keygen: %v", err)
	}
	updated, err := api.EnrollKey(account.ID, account.Token, pubKey, "nport-wg")
	if err != nil {
		return fail("enroll: %v", err)
	}
	if len(updated.Config.Peers) == 0 {
		return fail("no peers in response")
	}

	peers := updated.Config.Peers
	out := usqueconfig.Config{
		PrivateKey:     base64.StdEncoding.EncodeToString(privKey),
		EndpointV4:     hostOnly(peers[0].Endpoint.V4),
		EndpointV6:     hostOnly(peers[0].Endpoint.V6),
		EndpointH2V4:   usqueconfig.DefaultEndpointH2V4,
		EndpointH2V6:   usqueconfig.DefaultEndpointH2V6,
		EndpointPubKey: peers[0].PublicKey,
		ID:             updated.ID,
		AccessToken:    account.Token,
		IPv4:           updated.Config.Interface.Addresses.V4,
		IPv6:           updated.Config.Interface.Addresses.V6,
		Transport:      "quic",
	}
	raw, err := json.Marshal(&out)
	if err != nil {
		return fail("marshal: %v", err)
	}
	return C.CString(string(raw))
}

// hostOnly strips an optional ":port" and brackets from an endpoint address.
func hostOnly(addr string) string {
	if addr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(addr, "[]")
}
