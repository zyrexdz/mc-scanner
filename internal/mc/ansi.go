package mc

import (
	"strings"
)

var ansiCodes = map[rune]string{
	'0': "\033[30m",
	'1': "\033[34m",
	'2': "\033[32m",
	'3': "\033[36m",
	'4': "\033[31m",
	'5': "\033[35m",
	'6': "\033[33m",
	'7': "\033[37m",
	'8': "\033[90m",
	'9': "\033[94m",
	'a': "\033[92m",
	'b': "\033[96m",
	'c': "\033[91m",
	'd': "\033[95m",
	'e': "\033[93m",
	'f': "\033[97m",
	'l': "\033[1m",
	'm': "\033[9m",
	'n': "\033[4m",
	'o': "\033[3m",
	'k': "\033[8m",
	'r': "\033[0m",
}

func MOTDToANSI(motd string) string {
	var sb strings.Builder
	sb.Grow(len(motd) + 16)
	i := 0
	for i < len(motd) {
		c := motd[i]
		if c == 0xC2 && i+1 < len(motd) && motd[i+1] == 0xA7 && i+2 < len(motd) {
			if code, ok := ansiCodes[rune(motd[i+2])|0x20]; ok {
				sb.WriteString(code)
			} else {
				sb.WriteByte(motd[i+2])
			}
			i += 3
			continue
		}
		if c == 0xA7 && i+1 < len(motd) {
			next := motd[i+1]
			if next >= 'A' && next <= 'Z' {
				next += 32
			}
			if code, ok := ansiCodes[rune(next)]; ok {
				sb.WriteString(code)
				i += 2
				continue
			}
		}
		if c == '{' && i+7 < len(motd) && motd[i+1] == '#' && motd[i+7] == '}' {
			hex := motd[i+2 : i+7]
			if isHex(hex) {
				r, g, b := hexRGB(hex)
				sb.WriteString("\033[38;2;")
				sb.WriteString(itoa(r))
				sb.WriteByte(';')
				sb.WriteString(itoa(g))
				sb.WriteByte(';')
				sb.WriteString(itoa(b))
				sb.WriteByte('m')
				i += 8
				continue
			}
		}
		sb.WriteByte(c)
		i++
	}
	sb.WriteString("\033[0m")
	return sb.String()
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return len(s) > 0
}

func hexRGB(s string) (int, int, int) {
	r := hexValue(s[0])*16 + hexValue(s[1])
	g := hexValue(s[2])*16 + hexValue(s[3])
	b := hexValue(s[4])*16 + hexValue(s[5])
	return r, g, b
}

func hexValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return 0
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [4]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
