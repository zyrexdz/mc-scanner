package mc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
)

var ErrInvalidCIDR = errors.New("invalid CIDR")

type IPRange struct {
	Start uint32
	End   uint32
}

func (r IPRange) Count() uint64 {
	return uint64(r.End) - uint64(r.Start) + 1
}

func ParseCIDR(cidr string) (IPRange, error) {
	host, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return IPRange{}, fmt.Errorf("%w: %v", ErrInvalidCIDR, cidr)
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 {
		return IPRange{}, fmt.Errorf("%w: %v is not an IPv4 CIDR", ErrInvalidCIDR, cidr)
	}
	base := binary.BigEndian.Uint32(ipNet.IP.To4())
	if ones == 0 {
		return IPRange{Start: 0, End: 0xFFFFFFFF}, nil
	}
	hostBits := uint32(bits - ones)
	size := uint64(1) << hostBits
	if size > 1<<32 {
		size = 1 << 32
	}
	end := uint64(base) + size - 1
	if end > 0xFFFFFFFF {
		end = 0xFFFFFFFF
	}
	_ = host
	return IPRange{Start: base, End: uint32(end)}, nil
}

func ParseIP(ip string) (uint32, error) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return 0, fmt.Errorf("invalid IP: %q", ip)
	}
	v4 := parsed.To4()
	if v4 == nil {
		return 0, fmt.Errorf("not an IPv4 address: %q", ip)
	}
	return binary.BigEndian.Uint32(v4), nil
}

func IPToString(ip uint32) string {
	var buf [15]byte
	out := buf[:0]
	out = strconv.AppendUint(out, uint64(ip>>24), 10)
	out = append(out, '.')
	out = strconv.AppendUint(out, uint64((ip>>16)&0xFF), 10)
	out = append(out, '.')
	out = strconv.AppendUint(out, uint64((ip>>8)&0xFF), 10)
	out = append(out, '.')
	out = strconv.AppendUint(out, uint64(ip&0xFF), 10)
	return string(out)
}

func MakeJobKey(ip uint32, port int) uint64 {
	return uint64(ip)<<16 | uint64(uint16(port))
}
