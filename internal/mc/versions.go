package mc

import (
	"strings"
)

type Version struct {
	Name     string
	Protocol int
}

var versions = []Version{
	{"1.0.0", 22},
	{"1.0.1", 22},
	{"1.1", 23},
	{"1.2", 28},
	{"1.2.1", 28},
	{"1.2.2", 28},
	{"1.2.3", 28},
	{"1.2.4", 29},
	{"1.2.5", 29},
	{"1.3", 39},
	{"1.3.1", 39},
	{"1.3.2", 39},
	{"1.4", 47},
	{"1.4.1", 47},
	{"1.4.2", 47},
	{"1.4.3", 48},
	{"1.4.4", 49},
	{"1.4.5", 49},
	{"1.4.6", 51},
	{"1.4.7", 51},
	{"1.5", 60},
	{"1.5.1", 60},
	{"1.5.2", 61},
	{"1.6", 72},
	{"1.6.1", 73},
	{"1.6.2", 74},
	{"1.6.3", 77},
	{"1.6.4", 78},
	{"1.7", 3},
	{"1.7.1", 3},
	{"1.7.2", 4},
	{"1.7.3", 4},
	{"1.7.4", 4},
	{"1.7.5", 4},
	{"1.7.6", 5},
	{"1.7.7", 5},
	{"1.7.8", 5},
	{"1.7.9", 5},
	{"1.7.10", 5},
	{"1.8", 47},
	{"1.8.1", 47},
	{"1.8.2", 47},
	{"1.8.3", 47},
	{"1.8.4", 47},
	{"1.8.5", 47},
	{"1.8.6", 47},
	{"1.8.7", 47},
	{"1.8.8", 47},
	{"1.8.9", 47},
	{"1.9", 107},
	{"1.9.1", 108},
	{"1.9.2", 109},
	{"1.9.3", 110},
	{"1.9.4", 110},
	{"1.10", 210},
	{"1.10.1", 210},
	{"1.10.2", 210},
	{"1.11", 315},
	{"1.11.1", 316},
	{"1.11.2", 316},
	{"1.12", 335},
	{"1.12.1", 338},
	{"1.12.2", 340},
	{"1.13", 393},
	{"1.13.1", 401},
	{"1.13.2", 404},
	{"1.14", 477},
	{"1.14.1", 480},
	{"1.14.2", 485},
	{"1.14.3", 490},
	{"1.14.4", 498},
	{"1.15", 573},
	{"1.15.1", 575},
	{"1.15.2", 578},
	{"1.16", 735},
	{"1.16.1", 736},
	{"1.16.2", 751},
	{"1.16.3", 753},
	{"1.16.4", 754},
	{"1.16.5", 754},
	{"1.17", 755},
	{"1.17.1", 756},
	{"1.18", 757},
	{"1.18.1", 757},
	{"1.18.2", 758},
	{"1.19", 759},
	{"1.19.1", 760},
	{"1.19.2", 760},
	{"1.19.3", 761},
	{"1.19.4", 762},
	{"1.20", 763},
	{"1.20.1", 763},
	{"1.20.2", 764},
	{"1.20.3", 765},
	{"1.20.4", 765},
	{"1.20.5", 766},
	{"1.20.6", 766},
	{"1.21", 767},
	{"1.21.1", 767},
	{"1.21.2", 768},
	{"1.21.3", 768},
	{"1.21.4", 769},
	{"1.21.5", 770},
	{"1.21.6", 771},
	{"1.21.7", 772},
	{"1.21.8", 772},
	{"1.21.9", 773},
	{"1.21.10", 773},
	{"1.21.11", 774},
	{"26.1", 775},
	{"26.1.1", 775},
	{"26.1.2", 775},
	{"26.2", 776},
	{"26.3", 777},
	{"26.4", 778},
	{"26.4.1", 779},
}

var protocolToVersion = buildProtocolIndex()

func buildProtocolIndex() map[int]string {
	m := make(map[int]string, len(versions))
	for _, v := range versions {
		m[v.Protocol] = v.Name
	}
	return m
}

func LatestVersion() Version {
	return versions[len(versions)-1]
}

func LatestProtocol() int {
	return versions[len(versions)-1].Protocol
}

func AllVersions() []Version {
	out := make([]Version, len(versions))
	copy(out, versions)
	return out
}

func ProtocolForVersion(version string) (int, bool) {
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(version, "Java Edition "), "v"))
	for _, entry := range versions {
		if entry.Name == v {
			return entry.Protocol, true
		}
	}
	for _, entry := range versions {
		if strings.HasPrefix(entry.Name, v) {
			return entry.Protocol, true
		}
	}
	return 0, false
}

func VersionForProtocol(protocol int) (string, bool) {
	v, ok := protocolToVersion[protocol]
	return v, ok
}

func VersionKey(v string) ([3]int, bool) {
	var key [3]int
	if !isNumericVersion(v) {
		return key, false
	}
	parts := strings.Split(v, ".")
	for i := 0; i < len(parts) && i < 3; i++ {
		n, ok := atoiSmall(parts[i])
		if !ok {
			return key, false
		}
		key[i] = n
	}
	return key, true
}

func isNumericVersion(v string) bool {
	if v == "" {
		return false
	}
	dots := 0
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '.' {
			dots++
			if dots > 2 {
				return false
			}
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func atoiSmall(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
		if n > 1_000_000 {
			return 0, false
		}
	}
	return n, true
}

func CompareVersionKeys(a, b [3]int) int {
	for i := 0; i < 3; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}
