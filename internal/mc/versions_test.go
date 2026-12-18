package mc

import (
	"strings"
	"testing"
)

func TestLatestVersion(t *testing.T) {
	v := LatestVersion()
	if v.Name != "26.4.1" {
		t.Fatalf("latest version = %q, want 26.4.1", v.Name)
	}
	if v.Protocol != 779 {
		t.Fatalf("latest protocol = %d, want 779", v.Protocol)
	}
}

func TestProtocolLookups(t *testing.T) {
	cases := []struct {
		version  string
		protocol int
	}{
		{"1.8.9", 47},
		{"1.12.2", 340},
		{"1.16.5", 754},
		{"1.20.4", 765},
		{"1.21.1", 767},
		{"1.21.5", 770},
		{"1.21.11", 774},
		{"26.1", 775},
		{"26.4", 778},
		{"26.4.1", 779},
	}
	for _, c := range cases {
		got, ok := ProtocolForVersion(c.version)
		if !ok || got != c.protocol {
			t.Errorf("ProtocolForVersion(%q) = %d, %v; want %d, true", c.version, got, ok, c.protocol)
		}
	}
}

func TestVersionForProtocolRoundTrip(t *testing.T) {
	for _, v := range AllVersions() {
		got, ok := VersionForProtocol(v.Protocol)
		if !ok || got == "" {
			t.Errorf("VersionForProtocol(%d) = %q, %v; want non-empty", v.Protocol, got, ok)
		}
	}
}

func TestAllVersionsSortedAndAscendingProtocols(t *testing.T) {
	versions := AllVersions()
	if len(versions) < 100 {
		t.Fatalf("expected at least 100 known releases, got %d", len(versions))
	}
	var prev [3]int
	for i, v := range versions {
		key, ok := VersionKey(v.Name)
		if !ok {
			t.Fatalf("version %q is not numeric", v.Name)
		}
		if i > 0 && CompareVersionKeys(prev, key) > 0 {
			t.Fatalf("versions out of order at %q", v.Name)
		}
		prev = key
	}
	if versions[0].Name != "1.0.0" {
		t.Fatalf("first version = %q, want 1.0.0", versions[0].Name)
	}
}

func TestParseVersionRange(t *testing.T) {
	cases := []struct {
		spec    string
		version string
		want    bool
	}{
		{"all", "Paper 1.20.4", true},
		{"1.20.4", "Paper 1.20.4", true},
		{"1.20.4", "1.20.5", false},
		{"1.20-1.21", "Paper 1.20.4", true},
		{"1.20-1.21", "Paper 1.21.4", true},
		{"1.20-1.21", "1.19.4", false},
		{"1.20-1.21", "1.22", false},
		{"1.20.4-1.20.6", "1.20.5", true},
		{"1.20.4-1.20.6", "1.21", false},
		{"26.4.1", "Paper 26.4.1", true},
		{"26.1-26.4.1", "26.2", true},
		{"1.21.11", "1.21.11", true},
		{"1.8-1.12.2", "Paper 1.8.9", true},
		{"-1.12.2", "1.8.9", true},
		{"-1.12.2", "1.13", false},
		{"1.20-", "1.20.4", true},
		{"1.20-", "1.19", false},
	}
	for _, c := range cases {
		r, err := ParseVersionRange(c.spec)
		if err != nil {
			t.Fatalf("ParseVersionRange(%q): %v", c.spec, err)
		}
		if got := r.Matches(c.version); got != c.want {
			t.Errorf("range %q matches %q = %v, want %v", c.spec, c.version, got, c.want)
		}
	}
}

func TestParseVersionRangeErrors(t *testing.T) {
	for _, spec := range []string{"abc", "1.20.4.1", "1.21-1.20", "1.20-abc", "1.20-1.21-1.22"} {
		if _, err := ParseVersionRange(spec); err == nil {
			t.Errorf("ParseVersionRange(%q) should fail", spec)
		}
	}
}

func TestVersionKey(t *testing.T) {
	k, ok := VersionKey("1.20.4")
	if !ok || k != [3]int{1, 20, 4} {
		t.Fatalf("VersionKey(1.20.4) = %v, %v", k, ok)
	}
	k2, ok := VersionKey("26.4")
	if !ok || k2 != [3]int{26, 4, 0} {
		t.Fatalf("VersionKey(26.4) = %v, %v", k2, ok)
	}
	if CompareVersionKeys(k2, [3]int{26, 4, 1}) >= 0 {
		t.Fatal("26.4 should sort before 26.4.1")
	}
}

func TestExtractVersionToken(t *testing.T) {
	cases := map[string]string{
		"Paper 1.20.4":       "1.20.4",
		"Velocity 1.20.4":    "1.20.4",
		"1.21.5":             "1.21.5",
		"A Minecraft Server": "",
		"BungeeCord":         "",
		"Vanilla 26.4.1":     "26.4.1",
	}
	for in, want := range cases {
		got, _ := ExtractVersionToken(in)
		if got != want {
			t.Errorf("ExtractVersionToken(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestServerTypeParsing(t *testing.T) {
	types, err := ParseServerTypes("paper, velocity,spigot")
	if err != nil {
		t.Fatal(err)
	}
	if len(types) != 3 {
		t.Fatalf("got %d types, want 3", len(types))
	}
	if _, ok := types[ServerVelocity]; !ok {
		t.Error("velocity missing")
	}
	if _, err := ParseServerTypes("paper,nonsense"); err == nil {
		t.Error("expected error for unknown type")
	}
	if got := strings.ToLower(ServerPaper.String()); got != "paper" {
		t.Errorf("ServerPaper.String() = %q", got)
	}
}

func TestDetectServerType(t *testing.T) {
	cases := []struct {
		version string
		motd    string
		want    ServerType
	}{
		{"Paper 1.20.4", "A Minecraft Server", ServerPaper},
		{"Spigot 1.20.4", "", ServerSpigot},
		{"Velocity 1.20.4", "", ServerVelocity},
		{"1.20.4", "A Purpur Server", ServerPurpur},
		{"1.20.4", "A Minecraft Server", ServerVanilla},
		{"NeoForge 1.21", "", ServerNeoForge},
	}
	for _, c := range cases {
		if got := DetectServerType(c.version, c.motd, ""); got != c.want {
			t.Errorf("DetectServerType(%q, %q) = %v, want %v", c.version, c.motd, got, c.want)
		}
	}
}
