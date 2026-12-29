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
	return originalEndpointsForAddresses(connection.LocalAddr(), connection.RemoteAddr())
}

func originalEndpointsForAddresses(
	localAddress net.Addr,
	remoteAddress net.Addr,
) (netip.AddrPort, netip.AddrPort, error) {
	localIP, localPort, protocol, ok := pfAddress(localAddress)
	if !ok {
		return netip.AddrPort{}, netip.AddrPort{}, fmt.Errorf("PF destination lookup received unsupported local endpoint")
	}
	remoteIP, remotePort, remoteProtocol, remoteOK := pfAddress(remoteAddress)
	if !remoteOK || remoteProtocol != protocol {
		return netip.AddrPort{}, netip.AddrPort{}, fmt.Errorf("PF destination lookup received incompatible remote endpoint")
	}

	lookup := pfNatLook{
		af:        syscall.AF_INET,
		proto:     protocol,
		direction: pfOut,
	}
	switch {
	case remoteIP.To4() != nil && localIP.To4() != nil:
		copy(lookup.saddr[:net.IPv4len], remoteIP.To4())
		copy(lookup.daddr[:net.IPv4len], localIP.To4())
	case remoteIP.To16() != nil && localIP.To16() != nil:
		copy(lookup.saddr[:], remoteIP.To16())
		copy(lookup.daddr[:], localIP.To16())
		lookup.af = syscall.AF_INET6
	default:
		return netip.AddrPort{}, netip.AddrPort{}, fmt.Errorf("PF destination lookup received mixed IP families")
	}
	setPFNatLookPort(&lookup.sxport, remotePort)
	setPFNatLookPort(&lookup.dxport, localPort)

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

func pfAddress(address net.Addr) (net.IP, int, uint8, bool) {
	switch value := address.(type) {
	case *net.TCPAddr:
		if value == nil {
			return nil, 0, 0, false
		}
		return value.IP, value.Port, syscall.IPPROTO_TCP, true
	case *net.UDPAddr:
		if value == nil {
			return nil, 0, 0, false
		}
		return value.IP, value.Port, syscall.IPPROTO_UDP, true
	default:
		return nil, 0, 0, false
	}
}

func setPFNatLookPort(destination *[4]byte, port int) {
	binary.NativeEndian.PutUint16(destination[:2], uint16(port))
}

func pfNatLookPort(source [4]byte) uint16 {
	return binary.NativeEndian.Uint16(source[:2])
}

func isRedirectListenerSelf(local net.Addr, target string) bool {
	localIP, localPort, _, ok := pfAddress(local)
	if !ok || localIP == nil {
		return false
	}
	targetAddress, err := netip.ParseAddrPort(target)
	if err != nil {
		return false
	}
	var parsedLocal netip.Addr
	if ipv4 := localIP.To4(); ipv4 != nil {
		parsedLocal = netip.AddrFrom4([4]byte(ipv4))
	} else {
		parsedLocal, _ = netip.AddrFromSlice(localIP)
	}
	localAddress := netip.AddrPortFrom(parsedLocal, uint16(localPort))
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
