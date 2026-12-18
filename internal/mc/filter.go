package mc

import (
	"fmt"
	"strings"
)

type VersionRange struct {
	unbounded bool
	hasStart  bool
	hasEnd    bool
	start     [3]int
	end       [3]int
	raw       string
}

func parseBound(spec string) ([3]int, int, bool) {
	var key [3]int
	parts := strings.Split(spec, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return key, 0, false
	}
	for i, part := range parts {
		n, ok := atoiSmall(part)
		if !ok {
			return key, 0, false
		}
		key[i] = n
	}
	return key, len(parts), true
}

func ParseVersionRange(spec string) (VersionRange, error) {
	spec = strings.TrimSpace(strings.ToLower(spec))
	if spec == "" || spec == "all" || spec == "*" {
		return VersionRange{unbounded: true, raw: "all"}, nil
	}
	if spec == "latest" {
		v := LatestVersion()
		key, ok := VersionKey(v.Name)
		if !ok {
			return VersionRange{}, fmt.Errorf("latest version %q is not numeric", v.Name)
		}
		return VersionRange{raw: v.Name, hasStart: true, hasEnd: true, start: key, end: key}, nil
	}
	parts := strings.Split(spec, "-")
	if len(parts) > 2 {
		return VersionRange{}, fmt.Errorf("invalid version range %q", spec)
	}
	out := VersionRange{raw: spec}
	startSpec := strings.TrimSpace(parts[0])
	endSpec := startSpec
	if len(parts) == 2 {
		endSpec = strings.TrimSpace(parts[1])
	}
	if startSpec != "" {
		key, count, ok := parseBound(startSpec)
		if !ok {
			return VersionRange{}, fmt.Errorf("invalid start version %q", startSpec)
		}
		out.start, out.hasStart = key, true
		if len(parts) == 2 && endSpec != "" && count < 3 {
			out.start[2] = 0
		}
	}
	if endSpec != "" {
		key, count, ok := parseBound(endSpec)
		if !ok {
			return VersionRange{}, fmt.Errorf("invalid end version %q", endSpec)
		}
		if count < 3 {
			key[count] = 0
			for i := count; i < 3; i++ {
				key[i] = 1<<30 - 1
			}
		}
		out.end, out.hasEnd = key, true
	}
	if !out.hasStart && !out.hasEnd {
		return VersionRange{}, fmt.Errorf("invalid version range %q", spec)
	}
	if out.hasStart && out.hasEnd && CompareVersionKeys(out.start, out.end) > 0 {
		return VersionRange{}, fmt.Errorf("version range start is after end: %q", spec)
	}
	return out, nil
}

func (r VersionRange) Matches(versionName string) bool {
	if r.unbounded {
		return true
	}
	token, ok := ExtractVersionToken(versionName)
	if !ok {
		return false
	}
	key, ok := VersionKey(token)
	if !ok {
		return false
	}
	if r.hasStart && CompareVersionKeys(key, r.start) < 0 {
		return false
	}
	if r.hasEnd && CompareVersionKeys(key, r.end) > 0 {
		return false
	}
	return true
}

type ServerFilter struct {
	types    map[ServerType]struct{}
	keywords []string
	version  VersionRange
}

func NewServerFilter(types map[ServerType]struct{}, keywords []string, version VersionRange) ServerFilter {
	lower := make([]string, 0, len(keywords))
	for _, kw := range keywords {
		lower = append(lower, strings.ToLower(kw))
	}
	return ServerFilter{types: types, keywords: lower, version: version}
}

func (f ServerFilter) Matches(info ServerInfo) bool {
	if len(f.types) > 0 {
		if _, ok := f.types[info.ServerType]; !ok {
			return false
		}
	}
	if len(f.keywords) > 0 {
		found := false
		lowerMOTD := strings.ToLower(info.MOTD)
		for _, kw := range f.keywords {
			if strings.Contains(lowerMOTD, kw) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if !f.version.Matches(info.VersionName) {
		if mapped, ok := VersionForProtocol(info.Protocol); !ok || !f.version.Matches(mapped) {
			return false
		}
	}
	return true
}

func ParseServerTypes(spec string) (map[ServerType]struct{}, error) {
	types := make(map[ServerType]struct{})
	spec = strings.ToLower(strings.TrimSpace(spec))
	if spec == "" || spec == "all" {
		return types, nil
	}
	for _, part := range strings.Split(spec, ",") {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		if name == "all" {
			types = make(map[ServerType]struct{})
			return types, nil
		}
		typ, ok := ParseServerType(name)
		if !ok {
			return nil, fmt.Errorf("unknown server type %q (known: %s)", name, strings.Join(ValidServerTypeNames(), ", "))
		}
		types[typ] = struct{}{}
	}
	return types, nil
}
