package mc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

const (
	StatusState       = 1
	DefaultTimeoutMs  = 1500
	MaxResponseLength = 1 << 20
	MaxPacketLength   = 4 << 20
)

var (
	ErrVarIntTooLong  = errors.New("varint too long")
	ErrIncompleteData = errors.New("incomplete data")
	ErrPacketTooLarge = errors.New("packet too large")
	ErrInvalidPacket  = errors.New("invalid packet")
)

func EncodeVarInt(value int) []byte {
	out := make([]byte, 0, 5)
	u := uint32(value)
	for {
		b := byte(u & 0x7F)
		u >>= 7
		if u != 0 {
			b |= 0x80
		}
		out = append(out, b)
		if u == 0 {
			return out
		}
	}
}

func AppendVarInt(dst []byte, value int) []byte {
	u := uint32(value)
	for {
		b := byte(u & 0x7F)
		u >>= 7
		if u != 0 {
			b |= 0x80
		}
		dst = append(dst, b)
		if u == 0 {
			return dst
		}
	}
}

func AppendString(dst []byte, s string) []byte {
	dst = AppendVarInt(dst, len(s))
	return append(dst, s...)
}

func AppendUint16(dst []byte, v uint16) []byte {
	return append(dst, byte(v>>8), byte(v))
}

func DecodeVarInt(data []byte) (value, n int, err error) {
	var shift uint
	for i := 0; i < len(data); i++ {
		if i >= 5 {
			return 0, 0, ErrVarIntTooLong
		}
		b := data[i]
		value |= int(b&0x7F) << shift
		if b&0x80 == 0 {
			return int(int32(value)), i + 1, nil
		}
		shift += 7
	}
	return 0, 0, ErrIncompleteData
}

func ReadVarInt(r io.Reader) (int, error) {
	var value int
	var shift uint
	var buf [1]byte
	for i := 0; i < 5; i++ {
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return 0, err
		}
		b := buf[0]
		value |= int(b&0x7F) << shift
		if b&0x80 == 0 {
			return int(int32(value)), nil
		}
		shift += 7
	}
	return 0, ErrVarIntTooLong
}

type Handshake struct {
	Protocol int
	Host     string
	Port     uint16
	Next     int
}

func BuildHandshake(h Handshake) []byte {
	body := make([]byte, 0, 64)
	body = append(body, 0x00)
	body = AppendVarInt(body, h.Protocol)
	body = AppendString(body, h.Host)
	body = AppendUint16(body, h.Port)
	body = AppendVarInt(body, h.Next)

	out := make([]byte, 0, len(body)+3)
	out = AppendVarInt(out, len(body))
	out = append(out, body...)
	return out
}

func BuildStatusRequest() []byte {
	return []byte{0x01, 0x00}
}

func readPacket(r io.Reader) ([]byte, error) {
	length, err := ReadVarInt(r)
	if err != nil {
		return nil, err
	}
	if length < 0 || length > MaxPacketLength {
		return nil, ErrPacketTooLarge
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func ReadStatusResponse(r io.Reader) (string, error) {
	packet, err := readPacket(r)
	if err != nil {
		return "", err
	}
	if len(packet) < 2 {
		return "", ErrInvalidPacket
	}
	packetID, n, err := DecodeVarInt(packet)
	if err != nil {
		return "", err
	}
	if packetID != 0x00 {
		return "", fmt.Errorf("unexpected packet id %d", packetID)
	}
	rest := packet[n:]
	jsonLength, n, err := DecodeVarInt(rest)
	if err != nil {
		return "", err
	}
	if jsonLength < 0 || jsonLength > MaxResponseLength {
		return "", fmt.Errorf("response length %d out of range", jsonLength)
	}
	body := rest[n:]
	if len(body) < jsonLength {
		return "", ErrIncompleteData
	}
	return string(body[:jsonLength]), nil
}

func readKickPacket(conn net.Conn) ([]byte, error) {
	var head [3]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return nil, err
	}
	if head[0] != 0xFF {
		return nil, fmt.Errorf("unexpected packet id 0x%02x", head[0])
	}
	length := int(binary.BigEndian.Uint16(head[1:3]))
	if length > 256 {
		length = 256
	}
	buf := make([]byte, length*2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

type LegacyResult struct {
	Protocol int
	Version  string
	MOTD     string
	Online   int
	Max      int
}

func LegacyRequest16(host string, port uint16, protocol byte) []byte {
	out := []byte{0xFE, 0x01, 0xFA}
	out = appendUint16(out, 11)
	for _, r := range "MC|PingHost" {
		out = append(out, byte(r>>8), byte(r))
	}
	hostUnits := 0
	for _, r := range host {
		if r > 0xFFFF {
			hostUnits += 2
		} else {
			hostUnits++
		}
	}
	out = appendUint16(out, uint16(7+hostUnits*2))
	out = append(out, protocol)
	out = appendUint16(out, uint16(hostUnits))
	for _, r := range host {
		if r > 0xFFFF {
			r16 := r - 0x10000
			hi := 0xD800 + (r16 >> 10)
			lo := 0xDC00 + (r16 & 0x3FF)
			out = append(out, byte(hi>>8), byte(hi), byte(lo>>8), byte(lo))
		} else {
			out = append(out, byte(r>>8), byte(r))
		}
	}
	out = appendUint16(out, port)
	return out
}

func appendUint16(dst []byte, v uint16) []byte {
	return append(dst, byte(v>>8), byte(v))
}

func EncodeUTF16BE(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for _, r := range s {
		if r > 0xFFFF {
			r16 := r - 0x10000
			hi := 0xD800 + (r16 >> 10)
			lo := 0xDC00 + (r16 & 0x3FF)
			out = append(out, byte(hi>>8), byte(hi), byte(lo>>8), byte(lo))
			continue
		}
		out = append(out, byte(r>>8), byte(r))
	}
	return out
}

func DecodeUTF16BE(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	units := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		units = append(units, binary.BigEndian.Uint16(b[i:i+2]))
	}
	var sb []rune
	for i := 0; i < len(units); i++ {
		u := units[i]
		if u >= 0xD800 && u <= 0xDBFF && i+1 < len(units) {
			lo := units[i+1]
			if lo >= 0xDC00 && lo <= 0xDFFF {
				cp := 0x10000 + (int(u-0xD800) << 10) + int(lo-0xDC00)
				sb = append(sb, rune(cp))
				i++
				continue
			}
		}
		sb = append(sb, rune(u))
	}
	return string(sb)
}

func ParseLegacyResponse(raw []byte) (LegacyResult, error) {
	if len(raw) < 2 {
		return LegacyResult{}, ErrIncompleteData
	}
	text := DecodeUTF16BE(raw)
	return ParseLegacyString(text)
}

func ParseLegacyString(text string) (LegacyResult, error) {
	if text == "" {
		return LegacyResult{}, ErrInvalidPacket
	}
	var res LegacyResult
	if strings.HasPrefix(text, "§1") {
		parts := splitNul(text)
		if len(parts) < 6 {
			return LegacyResult{}, ErrInvalidPacket
		}
		res.Protocol = atoiDefault(parts[1], -1)
		res.Version = parts[2]
		res.MOTD = parts[3]
		res.Online = atoiDefault(parts[4], 0)
		res.Max = atoiDefault(parts[5], 0)
		return res, nil
	}
	parts := strings.Split(text, "§")
	if len(parts) < 3 {
		res.MOTD = text
		return res, nil
	}
	res.Protocol = -1
	res.Version = "Old"
	res.MOTD = parts[0]
	res.Online = atoiDefault(parts[1], 0)
	res.Max = atoiDefault(parts[2], 0)
	return res, nil
}

func splitNul(s string) []string {
	out := make([]string, 0, 6)
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == 0 {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

func atoiDefault(s string, def int) int {
	if len(s) == 0 {
		return def
	}
	neg := false
	i := 0
	if s[0] == '-' {
		neg = true
		i = 1
	}
	n := 0
	start := i
	for ; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return def
		}
		n = n*10 + int(c-'0')
		if n > 1_000_000_000 {
			return def
		}
	}
	if start == i {
		return def
	}
	if neg {
		return -n
	}
	return n
}
