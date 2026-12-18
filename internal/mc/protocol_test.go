package mc

import (
	"bytes"
	"testing"
)

func TestVarIntRoundTrip(t *testing.T) {
	values := []int{0, 1, 2, 127, 128, 255, 2097151, 2147483647, -1, -2147483648}
	for _, v := range values {
		encoded := EncodeVarInt(v)
		got, n, err := DecodeVarInt(encoded)
		if err != nil {
			t.Fatalf("DecodeVarInt(%d): %v", v, err)
		}
		if n != len(encoded) || got != v {
			t.Errorf("roundtrip %d -> %d (n=%d)", v, got, n)
		}
		read, err := ReadVarInt(bytes.NewReader(encoded))
		if err != nil || read != v {
			t.Errorf("ReadVarInt(%d) = %d, %v", v, read, err)
		}
	}
}

func TestVarIntTooLong(t *testing.T) {
	if _, _, err := DecodeVarInt([]byte{0x80, 0x80, 0x80, 0x80, 0x80, 0x01}); err == nil {
		t.Fatal("expected varint too long error")
	}
	if _, err := ReadVarInt(bytes.NewReader([]byte{0x80, 0x80, 0x80, 0x80, 0x80})); err == nil {
		t.Fatal("expected varint too long error from reader")
	}
}

func TestVarIntIncomplete(t *testing.T) {
	if _, _, err := DecodeVarInt([]byte{0x80}); err == nil {
		t.Fatal("expected incomplete varint error")
	}
}

func TestHandshakeBytes(t *testing.T) {
	pkt := BuildHandshake(Handshake{Protocol: 767, Host: "localhost", Port: 25565, Next: 1})
	length, n, err := DecodeVarInt(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if length != len(pkt)-n {
		t.Fatalf("packet length %d != remaining %d", length, len(pkt)-n)
	}
	body := pkt[n:]
	if body[0] != 0x00 {
		t.Fatalf("packet id = %d, want 0", body[0])
	}
}

func TestStatusResponseParsing(t *testing.T) {
	payload := `{"version":{"name":"Paper 1.20.4","protocol":765},"players":{"max":20,"online":5,"sample":[{"name":"Steve"},{"name":"Alex"}]},"description":{"text":"Hello ","color":"gold","extra":[{"text":"World","bold":true}]},"favicon":"data:image/png;base64,AAA"}`
	body := append([]byte{0x00}, AppendVarInt(nil, len(payload))...)
	body = append(body, payload...)
	var stream []byte
	stream = AppendVarInt(stream, len(body))
	stream = append(stream, body...)

	reader := bytes.NewReader(stream)
	got, err := ReadStatusResponse(reader)
	if err != nil {
		t.Fatalf("ReadStatusResponse: %v", err)
	}
	if got != payload {
		t.Fatal("payload mismatch")
	}
}

func TestStatusResponseRejectsBadLength(t *testing.T) {
	body := []byte{0x00, 0xFF, 0xFF, 0xFF, 0x7F}
	stream := append(AppendVarInt(nil, len(body)), body...)
	if _, err := ReadStatusResponse(bytes.NewReader(stream)); err == nil {
		t.Fatal("expected error for oversized declared json length")
	}
}

func TestStatusResponseTruncated(t *testing.T) {
	body := []byte{0x00, 0x20}
	stream := append(AppendVarInt(nil, len(body)), body...)
	if _, err := ReadStatusResponse(bytes.NewReader(stream)); err == nil {
		t.Fatal("expected error for truncated response")
	}
}

func TestParseStatusJSON(t *testing.T) {
	raw := `{"version":{"name":"Paper 1.20.4","protocol":765},"players":{"max":20,"online":5,"sample":[{"name":"Steve"},{"name":""},{"name":"Alex"}]},"description":{"text":"Hello ","color":"gold","extra":[{"text":"World","color":"red","bold":true,"italic":true,"strikethrough":true,"underlined":true}]}}`
	info, err := ParseStatusJSON(raw, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if info.MaxPlayers != 20 || info.OnlinePlayers != 5 {
		t.Errorf("players = %d/%d", info.OnlinePlayers, info.MaxPlayers)
	}
	if info.PlayerCount != 2 {
		t.Errorf("player count = %d, want 2", info.PlayerCount)
	}
	if info.ServerType != ServerPaper {
		t.Errorf("server type = %v, want Paper", info.ServerType)
	}
	if info.MOTD != "§6Hello §c§l§m§n§oWorld§r" {
		t.Errorf("MOTD = %q", info.MOTD)
	}
}

func TestParseStatusJSONMaxSample(t *testing.T) {
	raw := `{"version":{"name":"Paper 1.20.4","protocol":765},"players":{"max":20,"online":5,"sample":[{"name":"A"},{"name":"B"},{"name":"C"}]}}`
	info, err := ParseStatusJSON(raw, 2)
	if err != nil {
		t.Fatal(err)
	}
	if info.PlayerCount != 2 {
		t.Errorf("player count = %d, want 2", info.PlayerCount)
	}
}

func TestParseStatusJSONInvalid(t *testing.T) {
	if _, err := ParseStatusJSON("not json", 10); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseStatusJSONMissingVersion(t *testing.T) {
	raw := `{"players":{"max":10,"online":2},"description":"Hi"}`
	info, err := ParseStatusJSON(raw, 10)
	if err != nil {
		t.Fatal(err)
	}
	if info.VersionName != "" || info.MOTD != "Hi" {
		t.Errorf("unexpected info: %+v", info)
	}
}

func TestLegacyStringParsing(t *testing.T) {
	raw := "§1\x0047\x001.4.2\x00A Minecraft Server\x003\x0020"
	res, err := ParseLegacyString(raw)
	if err != nil {
		t.Fatal(err)
	}
	if res.Protocol != 47 || res.Version != "1.4.2" || res.MOTD != "A Minecraft Server" || res.Online != 3 || res.Max != 20 {
		t.Fatalf("unexpected legacy result: %+v", res)
	}
}

func TestLegacyOldParsing(t *testing.T) {
	res, err := ParseLegacyString("A Minecraft Server§5§20")
	if err != nil {
		t.Fatal(err)
	}
	if res.Online != 5 || res.Max != 20 || res.MOTD != "A Minecraft Server" {
		t.Fatalf("unexpected legacy old result: %+v", res)
	}
}

func TestLegacyUTF16RoundTrip(t *testing.T) {
	s := "§1\x0047\x001.4.2\x00A Minecraft Server\x003\x0020"
	raw := EncodeUTF16BE(s)
	res, err := ParseLegacyResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if res.Version != "1.4.2" || res.Max != 20 {
		t.Fatalf("unexpected: %+v", res)
	}
}

func TestLegacyDecodeNoPanic(t *testing.T) {
	for _, in := range []string{"", "\x00", "\x00\x00", "a\x00b"} {
		raw := EncodeUTF16BE(in)
		_ = DecodeUTF16BE(raw)
		if _, err := ParseLegacyResponse(raw); err == nil && in == "" {
			t.Log("empty legacy string returned no error as expected for empty input")
		}
	}
}

func TestLegacyRequest16(t *testing.T) {
	out := LegacyRequest16("localhost", 25565, 74)
	if len(out) < 3 || out[0] != 0xFE || out[1] != 0x01 || out[2] != 0xFA {
		t.Fatalf("bad legacy header: %x", out[:3])
	}
	if !bytes.Contains(out, []byte("MC|PingHost")) && !bytes.Contains(out, EncodeUTF16BE("MC|PingHost")) {
		t.Fatal("legacy request missing MC|PingHost")
	}
}

func TestComponentTextVariants(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{"plain", "plain"},
		{map[string]any{"text": "hi"}, "hi"},
		{map[string]any{"text": "hi", "bold": true}, "§lhi§r"},
		{map[string]any{"text": "a", "bold": true, "extra": []any{map[string]any{"text": "b"}}}, "§lab§r"},
		{[]any{map[string]any{"text": "a"}, "b"}, "ab"},
		{map[string]any{"text": 42}, "42"},
		{nil, ""},
	}
	for _, c := range cases {
		if got := ComponentText(c.in); got != c.want {
			t.Errorf("ComponentText(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestComponentTextInheritance(t *testing.T) {
	node := map[string]any{
		"text":  "root ",
		"color": "gold",
		"bold":  true,
		"extra": []any{
			map[string]any{"text": "child"},
			map[string]any{"text": " reset", "color": "red", "bold": false},
		},
	}
	got := ComponentText(node)
	want := "§6§lroot child§c reset§r"
	if got != want {
		t.Errorf("ComponentText = %q, want %q", got, want)
	}
}

func TestMOTDToANSI(t *testing.T) {
	if got := MOTDToANSI("§aHello §lWorld"); got != "\033[92mHello \033[1mWorld\033[0m" {
		t.Errorf("got %q", got)
	}
	if got := MOTDToANSI("plain"); got != "plain\033[0m" {
		t.Errorf("got %q", got)
	}
	if got := MOTDToANSI("§AHI"); got != "\033[92mHI\033[0m" {
		t.Errorf("uppercase code: got %q", got)
	}
}

func TestFilterMatches(t *testing.T) {
	types := map[ServerType]struct{}{ServerPaper: {}}
	rng, _ := ParseVersionRange("1.20-1.21")
	f := NewServerFilter(types, []string{"hello"}, rng)

	good := ServerInfo{VersionName: "Paper 1.20.4", Protocol: 765, ServerType: ServerPaper, MOTD: "Hello world"}
	if !f.Matches(good) {
		t.Error("expected good server to match")
	}
	wrongType := good
	wrongType.ServerType = ServerSpigot
	if f.Matches(wrongType) {
		t.Error("expected wrong type to be rejected")
	}
	wrongVersion := good
	wrongVersion.VersionName = "Paper 1.19.4"
	wrongVersion.Protocol = 762
	if f.Matches(wrongVersion) {
		t.Error("expected wrong version to be rejected")
	}
	noKeyword := good
	noKeyword.MOTD = "nothing"
	if f.Matches(noKeyword) {
		t.Error("expected missing keyword to be rejected")
	}
}

func TestFilterProtocolFallback(t *testing.T) {
	rng, _ := ParseVersionRange("1.20.4")
	f := NewServerFilter(nil, nil, rng)
	info := ServerInfo{VersionName: "Some Custom Name", Protocol: 765}
	if !f.Matches(info) {
		t.Error("expected protocol fallback to match 1.20.4")
	}
}
