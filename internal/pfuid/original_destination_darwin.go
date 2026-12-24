//go:build darwin

package pfuid

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

const (
	pfOut       = 2
	diocNatLook = 0xc0544417
)

type pfNatLook struct {
	saddr, daddr, rsaddr, rdaddr     [16]byte
	sxport, dxport, rsxport, rdxport [4]byte
	af, proto, protoVariant          uint8
	direction                        uint8
}

const pfNatLookSize = int(unsafe.Sizeof(pfNatLook{}))

var _ [84 - pfNatLookSize]byte
var _ [pfNatLookSize - 84]byte

// ResolveConnection asks PF for the destination before REDIRECT. The accepted
// socket already identifies the state entry, avoiding a pfctl subprocess and a
// full state-table scan for every intercepted connection.
func (resolver *CachedPFStateResolver) ResolveConnection(
	ctx context.Context,
	connection net.Conn,
) (string, error) {
	target, _, err := resolver.resolveConnectionIdentity(ctx, connection)
	return target, err
}

func (resolver *CachedPFStateResolver) ResolveConnectionIdentity(
	ctx context.Context,
	connection net.Conn,
) (string, string, error) {
	return resolver.resolveConnectionIdentity(ctx, connection)
}

func (resolver *CachedPFStateResolver) resolveConnectionIdentity(
	ctx context.Context,
	connection net.Conn,
) (string, string, error) {
	source, targetAddress, err := originalEndpointsForConnection(connection)
	target := targetAddress.String()
	if err == nil && !isRedirectListenerSelf(connection.LocalAddr(), target) {
		if originalSource, sourceErr := resolver.ResolveSource(
			ctx,
			connection.RemoteAddr(),
		); sourceErr == nil {
			source = netip.MustParseAddrPort(originalSource)
		}
		return target, source.String(), nil
	}
	// Older PF implementations or restricted /dev/pf access retain the
	// existing state-table resolver as a compatibility fallback.
	originalSource := connection.RemoteAddr().String()
	if resolvedSource, sourceErr := resolver.ResolveSource(
		ctx,
		connection.RemoteAddr(),
	); sourceErr == nil {
		originalSource = resolvedSource
	}
	target, err = resolver.Resolve(ctx, connection.RemoteAddr())
	if err != nil {
		return "", "", err
	}
	if isRedirectListenerSelf(connection.LocalAddr(), target) {
		return "", "", errors.New("PF original destination resolved to the transparent listener")
	}
	return target, originalSource, nil
}

func originalEndpointsForConnection(
	connection net.Conn,
) (netip.AddrPort, netip.AddrPort, error) {
	local, localOK := connection.LocalAddr().(*net.TCPAddr)
	remote, remoteOK := connection.RemoteAddr().(*net.TCPAddr)
	if !localOK || !remoteOK {
		return netip.AddrPort{}, netip.AddrPort{}, fmt.Errorf("PF destination lookup requires TCP endpoints")
	}

	lookup := pfNatLook{
		af:        syscall.AF_INET,
		proto:     syscall.IPPROTO_TCP,
		direction: pfOut,
	}
	switch {
	case remote.IP.To4() != nil && local.IP.To4() != nil:
		copy(lookup.saddr[:net.IPv4len], remote.IP.To4())
		copy(lookup.daddr[:net.IPv4len], local.IP.To4())
	case remote.IP.To16() != nil && local.IP.To16() != nil:
		copy(lookup.saddr[:], remote.IP.To16())
		copy(lookup.daddr[:], local.IP.To16())
		lookup.af = syscall.AF_INET6
	default:
		return netip.AddrPort{}, netip.AddrPort{}, fmt.Errorf("PF destination lookup received mixed IP families")
	}
	setPFNatLookPort(&lookup.sxport, remote.Port)
	setPFNatLookPort(&lookup.dxport, local.Port)

	fd, err := syscall.Open("/dev/pf", syscall.O_RDONLY, 0)
	if err != nil {
		return netip.AddrPort{}, netip.AddrPort{}, fmt.Errorf("open /dev/pf: %w", err)
	}
	defer syscall.Close(fd)
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(fd),
		diocNatLook,
		uintptr(unsafe.Pointer(&lookup)),
	); errno != 0 {
		return netip.AddrPort{}, netip.AddrPort{}, fmt.Errorf("DIOCNATLOOK: %w", errno)
	}

	source, err := natLookSource(lookup)
	if err != nil {
		return netip.AddrPort{}, netip.AddrPort{}, err
	}
	destination, err := natLookDestination(lookup)
	if err != nil {
		return netip.AddrPort{}, netip.AddrPort{}, err
	}
	return source, destination, nil
}

func setPFNatLookPort(destination *[4]byte, port int) {
	binary.NativeEndian.PutUint16(destination[:2], uint16(port))
}

func pfNatLookPort(source [4]byte) uint16 {
	return binary.NativeEndian.Uint16(source[:2])
}

func isRedirectListenerSelf(local net.Addr, target string) bool {
	tcpLocal, ok := local.(*net.TCPAddr)
	if !ok || tcpLocal == nil || tcpLocal.IP == nil {
		return false
	}
	targetAddress, err := netip.ParseAddrPort(target)
	if err != nil {
		return false
	}
	var localIP netip.Addr
	if ipv4 := tcpLocal.IP.To4(); ipv4 != nil {
		localIP = netip.AddrFrom4([4]byte(ipv4))
	} else {
		localIP, _ = netip.AddrFromSlice(tcpLocal.IP)
	}
	localAddress := netip.AddrPortFrom(localIP, uint16(tcpLocal.Port))
	return targetAddress == localAddress
}

func natLookDestination(lookup pfNatLook) (netip.AddrPort, error) {
	return natLookEndpoint(lookup, lookup.rdaddr, lookup.rdxport)
}

func natLookSource(lookup pfNatLook) (netip.AddrPort, error) {
	return natLookEndpoint(lookup, lookup.rsaddr, lookup.rsxport)
}

func natLookEndpoint(
	lookup pfNatLook,
	rawAddress [16]byte,
	rawPort [4]byte,
) (netip.AddrPort, error) {
	var (
		address netip.Addr
		ok      bool
	)
	switch lookup.af {
	case syscall.AF_INET:
		address, ok = netip.AddrFromSlice(rawAddress[:net.IPv4len])
	case syscall.AF_INET6:
		address, ok = netip.AddrFromSlice(rawAddress[:])
	default:
		return netip.AddrPort{}, fmt.Errorf("PF returned unsupported address family %d", lookup.af)
	}
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("PF returned an invalid address")
	}
	port := pfNatLookPort(rawPort)
	if port == 0 {
		return netip.AddrPort{}, fmt.Errorf("PF returned an invalid port")
	}
	return netip.AddrPortFrom(address, port), nil
}
