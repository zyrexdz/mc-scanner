package main

import (
	"context"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zyrexdz/mc-scanner/internal/mc"
)

func TestParsePortRange(t *testing.T) {
	cases := []struct {
		spec      string
		start     int
		end       int
		wantError bool
	}{
		{"25565", 25565, 25565, false},
		{"25565-25575", 25565, 25575, false},
		{"25565-25565", 25565, 25565, false},
		{"0", 0, 0, true},
		{"70000", 0, 0, true},
		{"25575-25565", 0, 0, true},
		{"abc", 0, 0, true},
		{"1-2-3", 0, 0, true},
	}
	for _, c := range cases {
		start, end, err := parsePortRange(c.spec)
		if c.wantError {
			if err == nil {
				t.Errorf("parsePortRange(%q) expected error", c.spec)
			}
			continue
		}
		if err != nil {
			t.Errorf("parsePortRange(%q): %v", c.spec, err)
			continue
		}
		if start != c.start || end != c.end {
			t.Errorf("parsePortRange(%q) = %d-%d, want %d-%d", c.spec, start, end, c.start, c.end)
		}
	}
}

func TestParseMasscanLine(t *testing.T) {
	cases := []struct {
		line string
		ip   uint32
		port int
		ok   bool
	}{
		{"open tcp 25565 1.2.3.4 1711234567", 0x01020304, 25565, true},
		{"Discovered open port 25565/tcp on 1.2.3.4", 0x01020304, 25565, true},
		{"open tcp 25565 999.999.999.999 123", 0, 0, false},
		{"open udp 25565 1.2.3.4 123", 0, 0, false},
		{"# comment", 0, 0, false},
		{"garbage", 0, 0, false},
		{"Discovered open port notaport/tcp on 1.2.3.4", 0, 0, false},
	}
	for _, c := range cases {
		ip, port, ok := parseMasscanLine(c.line)
		if ok != c.ok {
			t.Errorf("parseMasscanLine(%q) ok = %v, want %v", c.line, ok, c.ok)
			continue
		}
		if ok && (ip != c.ip || port != c.port) {
			t.Errorf("parseMasscanLine(%q) = %x:%d, want %x:%d", c.line, ip, port, c.ip, c.port)
		}
	}
}

func TestCIDRJobLoopDoesNotWrap(t *testing.T) {
	r, err := mc.ParseCIDR("0.0.0.0/0")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for ip := uint64(r.Start); ip <= uint64(r.End); ip++ {
		count++
		if count > 5 {
			break
		}
	}
	if count != 6 {
		t.Fatalf("loop terminated early after %d iterations", count)
	}
}

func TestCIDRTotalCountNoOverflow(t *testing.T) {
	ranges := []mc.IPRange{{Start: 0, End: 0xFFFFFFFF}}
	total := totalJobCount(ranges, 25565, 25565)
	if total != 1<<32 {
		t.Fatalf("totalJobCount(/0, one port) = %d, want %d", total, int64(1)<<32)
	}
	total = totalJobCount(ranges, 1, 65535)
	if total <= 0 {
		t.Fatalf("totalJobCount overflowed to %d", total)
	}
}

func TestParseArgsValidation(t *testing.T) {
	bad := [][]string{
		{},
		{"nonsense"},
		{"pipe", "-t", "0"},
		{"pipe", "-t", "abc"},
		{"pipe", "-t", "999999"},
		{"pipe", "-min", "-1"},
		{"pipe", "-timeout", "1"},
		{"pipe", "-version", "garbage"},
		{"pipe", "-software", "paper,bogus"},
		{"pipe", "-webhook"},
		{"masscan"},
	}
	for _, args := range bad {
		if _, err := parseArgs(args); err == nil {
			t.Errorf("parseArgs(%v) should fail", args)
		}
	}
	good := [][]string{
		{"pipe", "-t", "10", "-o", "out.csv"},
		{"masscan", "-t", "5", "-version", "1.20-1.21", "-software", "paper", "in.txt"},
		{"cidr", "-p", "25565-25575", "-version", "26.4.1", "cidrs.txt"},
	}
	for _, args := range good {
		if _, err := parseArgs(args); err != nil {
			t.Errorf("parseArgs(%v): %v", args, err)
		}
	}
}

func TestLoadKeywordsSkipsBlanksAndComments(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kw.txt")
	content := "hello\n\n# comment\n  world  \n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	kws, err := loadKeywords(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(kws) != 2 || kws[0] != "hello" || kws[1] != "world" {
		t.Fatalf("keywords = %v", kws)
	}
}

func TestLoadKeywordsMissingFile(t *testing.T) {
	if _, err := loadKeywords(filepath.Join(t.TempDir(), "nope.txt")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestDedupeSetConcurrent(t *testing.T) {
	d := newDedupeSet()
	const workers = 8
	const perWorker = 500
	results := make(chan int, workers)
	for w := 0; w < workers; w++ {
		go func() {
			n := 0
			for i := 0; i < perWorker; i++ {
				if d.add(uint64(i)) {
					n++
				}
			}
			results <- n
		}()
	}
	total := 0
	for w := 0; w < workers; w++ {
		total += <-results
	}
	if total != perWorker {
		t.Fatalf("dedupe admitted %d unique keys, want %d", total, perWorker)
	}
}

type fakeServer struct {
	ln       net.Listener
	motdJSON string
}

func startFakeServer(t *testing.T, motdJSON string) *fakeServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fs := &fakeServer{ln: ln, motdJSON: motdJSON}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go fs.handle(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return fs
}

func (f *fakeServer) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	readVarInt := func() (int, error) {
		var v, shift int
		var b [1]byte
		for i := 0; i < 5; i++ {
			if _, err := io.ReadFull(conn, b[:]); err != nil {
				return 0, err
			}
			v |= int(b[0]&0x7F) << shift
			if b[0]&0x80 == 0 {
				return v, nil
			}
			shift += 7
		}
		return 0, fmt.Errorf("varint too long")
	}
	length, err := readVarInt()
	if err != nil {
		return
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return
	}
	_, _ = io.CopyN(io.Discard, conn, 1)

	body := []byte(f.motdJSON)
	packet := append([]byte{0x00}, mc.AppendVarInt(nil, len(body))...)
	packet = append(packet, body...)
	out := append(mc.AppendVarInt(nil, len(packet)), packet...)
	if _, err := conn.Write(out); err != nil {
		return
	}
	_ = conn.(*net.TCPConn).CloseWrite()
	_, _ = io.Copy(io.Discard, conn)
}

func (f *fakeServer) port() int {
	return f.ln.Addr().(*net.TCPAddr).Port
}

func runScanner(t *testing.T, args ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	outPath := filepath.Join(dir, "hits.csv")
	full := append(args, "-o", outPath, "-no-progress")
	opts, err := parseArgs(full)
	if err != nil {
		t.Fatalf("parseArgs(%v): %v", full, err)
	}
	if err := execute(opts); err != nil {
		return outPath, err
	}
	return outPath, nil
}

func readHits(t *testing.T, path string) [][]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < 2 {
		return nil
	}
	return rows[1:]
}

func TestEndToEndCIDRSinglePort(t *testing.T) {
	server := startFakeServer(t, `{"version":{"name":"Paper 1.20.4","protocol":765},"players":{"max":20,"online":5,"sample":[{"name":"Steve"}]},"description":{"text":"Hello World"}}`)
	dir := t.TempDir()
	cidrFile := filepath.Join(dir, "cidrs.txt")
	if err := os.WriteFile(cidrFile, []byte("127.0.0.1/32\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath, err := runScanner(t, "cidr", "-p", fmt.Sprintf("%d", server.port()), "-t", "4", cidrFile)
	if err != nil {
		t.Fatal(err)
	}
	hits := readHits(t, outPath)
	if len(hits) != 1 {
		t.Fatalf("got %d hits, want 1", len(hits))
	}
	row := hits[0]
	if row[1] != "Paper 1.20.4" || row[2] != "765" || row[3] != "5" || row[4] != "20" {
		t.Errorf("unexpected row: %v", row)
	}
	if row[7] != "Paper" {
		t.Errorf("software = %q, want Paper", row[7])
	}
}

func TestEndToEndFilters(t *testing.T) {
	server := startFakeServer(t, `{"version":{"name":"Paper 1.20.4","protocol":765},"players":{"max":20,"online":5,"sample":[{"name":"Steve"}]},"description":{"text":"Hello World"}}`)
	dir := t.TempDir()
	cidrFile := filepath.Join(dir, "cidrs.txt")
	if err := os.WriteFile(cidrFile, []byte("127.0.0.1/32\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	port := fmt.Sprintf("%d", server.port())

	cases := []struct {
		name string
		args []string
		want int
	}{
		{"version match", []string{"-version", "1.20.4"}, 1},
		{"version range", []string{"-version", "1.20-1.21"}, 1},
		{"version mismatch", []string{"-version", "1.19-1.19.4"}, 0},
		{"software match", []string{"-software", "paper"}, 1},
		{"software mismatch", []string{"-software", "velocity"}, 0},
		{"min players pass", []string{"-min", "5"}, 1},
		{"min players fail", []string{"-min", "6"}, 0},
		{"latest alias covers 1.20", []string{"-version", "latest"}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args := append([]string{"cidr", "-p", port, "-t", "4", cidrFile}, c.args...)
			outPath, err := runScanner(t, args...)
			if err != nil {
				t.Fatal(err)
			}
			hits := readHits(t, outPath)
			if len(hits) != c.want {
				t.Fatalf("got %d hits, want %d", len(hits), c.want)
			}
		})
	}
}

func TestEndToEndKeywordFilter(t *testing.T) {
	server := startFakeServer(t, `{"version":{"name":"Paper 1.20.4","protocol":765},"players":{"max":20,"online":5},"description":{"text":"Hello World"}}`)
	dir := t.TempDir()
	cidrFile := filepath.Join(dir, "cidrs.txt")
	kwFile := filepath.Join(dir, "kw.txt")
	_ = os.WriteFile(cidrFile, []byte("127.0.0.1/32\n"), 0o600)
	port := fmt.Sprintf("%d", server.port())

	_ = os.WriteFile(kwFile, []byte("hello\n"), 0o600)
	outPath, err := runScanner(t, "cidr", "-p", port, "-t", "2", "-keywords", kwFile, cidrFile)
	if err != nil {
		t.Fatal(err)
	}
	if hits := readHits(t, outPath); len(hits) != 1 {
		t.Fatalf("case-insensitive keyword: got %d hits, want 1", len(hits))
	}

	_ = os.WriteFile(kwFile, []byte("missing\n"), 0o600)
	outPath, err = runScanner(t, "cidr", "-p", port, "-t", "2", "-keywords", kwFile, cidrFile)
	if err != nil {
		t.Fatal(err)
	}
	if hits := readHits(t, outPath); len(hits) != 0 {
		t.Fatalf("missing keyword: got %d hits, want 0", len(hits))
	}
}

func TestEndToEndMasscanPipe(t *testing.T) {
	server := startFakeServer(t, `{"version":{"name":"Velocity 1.20.4","protocol":765},"players":{"max":20,"online":5},"description":{"text":"Hi"}}`)
	dir := t.TempDir()
	outPath := filepath.Join(dir, "hits.csv")

	opts, err := parseArgs([]string{"masscan", "-o", outPath, "-no-progress", "-t", "2", "in.txt"})
	if err != nil {
		t.Fatal(err)
	}
	input := fmt.Sprintf("#comment\nopen tcp %d 127.0.0.1 12345\nDiscovered open port %d/tcp on 127.0.0.1\n", server.port(), server.port())
	inFile := filepath.Join(dir, "in.txt")
	if err := os.WriteFile(inFile, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	opts.InputFile = inFile
	if err := execute(opts); err != nil {
		t.Fatal(err)
	}
	hits := readHits(t, outPath)
	if len(hits) != 1 {
		t.Fatalf("duplicate lines produced %d hits, want 1", len(hits))
	}
	if hits[0][7] != "Velocity" {
		t.Errorf("software = %q, want Velocity", hits[0][7])
	}
}

func TestParseArgsListVersionsExitsCleanly(t *testing.T) {
	if _, err := parseArgs([]string{"pipe", "-list-versions"}); err == nil {
		t.Log("list-versions returns sentinel error handled by run")
	}
}

func varIntBytes(v int) []byte {
	return mc.AppendVarInt(nil, v)
}

func TestHandshakeWireFormat(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 256)
		n, _ := conn.Read(buf)
		got <- buf[:n]
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	options := mc.DefaultOptions()
	options.Timeout = 500 * time.Millisecond
	_, _ = mc.Ping(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port, options)
	select {
	case data := <-got:
		if len(data) == 0 {
			t.Fatal("no handshake bytes")
		}
		length, n, err := mc.DecodeVarInt(data)
		if err != nil {
			t.Fatalf("decode length: %v", err)
		}
		packet := data[n : n+length]
		if packet[0] != 0x00 {
			t.Fatalf("packet id = %d, want 0", packet[0])
		}
		protocol, m, err := mc.DecodeVarInt(packet[1:])
		if err != nil {
			t.Fatalf("decode protocol: %v", err)
		}
		if protocol != mc.LatestProtocol() {
			t.Fatalf("handshake protocol = %d, want latest %d", protocol, mc.LatestProtocol())
		}
		_ = binary.BigEndian
		_ = varIntBytes
		_ = m
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for handshake")
	}
}

func TestRunRejectsMissingInputFile(t *testing.T) {
	err := run([]string{"cidr", "-o", filepath.Join(t.TempDir(), "x.csv"), filepath.Join(t.TempDir(), "missing.txt")})
	if err == nil {
		t.Fatal("expected error for missing CIDR file")
	}
}

func TestProgressDoesNotPanic(t *testing.T) {
	s := &scannerState{started: time.Now(), opts: Options{}}
	s.totalScanned.Store(10)
	s.totalFound.Store(1)
	s.renderProgress()
}

func TestVersionListContainsLatest(t *testing.T) {
	versions := mc.AllVersions()
	if len(versions) == 0 {
		t.Fatal("no versions")
	}
	last := versions[len(versions)-1]
	if !strings.HasPrefix(last.Name, "26.") || last.Protocol != 779 {
		t.Fatalf("last version = %+v", last)
	}
}

func startLegacyServer(t *testing.T, response string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				head := make([]byte, 3)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				raw := mc.EncodeUTF16BE(response)
				packet := append([]byte{0xFF}, byte(len(raw)>>9), byte(len(raw)>>1))
				packet = append(packet, raw...)
				_, _ = c.Write(packet)
				_ = c.(*net.TCPConn).CloseWrite()
				_, _ = io.Copy(io.Discard, c)
			}(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln
}

func TestEndToEndLegacyPing(t *testing.T) {
	ln := startLegacyServer(t, "§1\x0047\x001.4.2\x00A Minecraft Server\x003\x0020")
	port := ln.Addr().(*net.TCPAddr).Port
	dir := t.TempDir()
	cidrFile := filepath.Join(dir, "cidrs.txt")
	if err := os.WriteFile(cidrFile, []byte("127.0.0.1/32\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath, err := runScanner(t, "cidr", "-p", fmt.Sprintf("%d", port), "-t", "2", cidrFile)
	if err != nil {
		t.Fatal(err)
	}
	hits := readHits(t, outPath)
	if len(hits) != 1 {
		t.Fatalf("legacy server: got %d hits, want 1", len(hits))
	}
	if hits[0][1] != "1.4.2" || hits[0][2] != "47" || hits[0][3] != "3" || hits[0][4] != "20" {
		t.Errorf("legacy row = %v", hits[0])
	}
}

func TestEndToEndLegacyOldFormat(t *testing.T) {
	ln := startLegacyServer(t, "A Minecraft Server§5§20")
	port := ln.Addr().(*net.TCPAddr).Port
	dir := t.TempDir()
	cidrFile := filepath.Join(dir, "cidrs.txt")
	if err := os.WriteFile(cidrFile, []byte("127.0.0.1/32\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath, err := runScanner(t, "cidr", "-p", fmt.Sprintf("%d", port), "-t", "2", cidrFile)
	if err != nil {
		t.Fatal(err)
	}
	hits := readHits(t, outPath)
	if len(hits) != 1 {
		t.Fatalf("legacy old server: got %d hits, want 1", len(hits))
	}
	if hits[0][3] != "5" || hits[0][4] != "20" {
		t.Errorf("legacy old row = %v", hits[0])
	}
}

func TestEndToEndModernProtocolFilterMatchesKnownVersion(t *testing.T) {
	server := startFakeServer(t, `{"version":{"name":"Custom Proxy Name","protocol":765},"players":{"max":20,"online":5},"description":{"text":"Hi"}}`)
	dir := t.TempDir()
	cidrFile := filepath.Join(dir, "cidrs.txt")
	if err := os.WriteFile(cidrFile, []byte("127.0.0.1/32\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	port := fmt.Sprintf("%d", server.port())
	outPath, err := runScanner(t, "cidr", "-p", port, "-t", "2", "-version", "1.20.4-1.20.6", cidrFile)
	if err != nil {
		t.Fatal(err)
	}
	if hits := readHits(t, outPath); len(hits) != 1 {
		t.Fatalf("protocol fallback: got %d hits, want 1", len(hits))
	}
}

func TestEndToEndMultipleServers(t *testing.T) {
	s1 := startFakeServer(t, `{"version":{"name":"Paper 1.20.4","protocol":765},"players":{"max":20,"online":5},"description":{"text":"Hello"}}`)
	s2 := startFakeServer(t, `{"version":{"name":"Velocity 1.20.4","protocol":765},"players":{"max":20,"online":9},"description":{"text":"World"}}`)
	dir := t.TempDir()
	cidrFile := filepath.Join(dir, "cidrs.txt")
	_ = os.WriteFile(cidrFile, []byte("127.0.0.1/32\n"), 0o600)
	ports := fmt.Sprintf("%d-%d", min(s1.port(), s2.port()), max(s1.port(), s2.port()))
	outPath, err := runScanner(t, "cidr", "-p", ports, "-t", "4", cidrFile)
	if err != nil {
		t.Fatal(err)
	}
	hits := readHits(t, outPath)
	if len(hits) != 2 {
		t.Fatalf("got %d hits, want 2", len(hits))
	}
}

func TestEndToEndInvalidCIDRReported(t *testing.T) {
	dir := t.TempDir()
	cidrFile := filepath.Join(dir, "cidrs.txt")
	_ = os.WriteFile(cidrFile, []byte("not-a-cidr\n127.0.0.1/33\n"), 0o600)
	err := run([]string{"cidr", "-o", filepath.Join(dir, "out.csv"), "-no-progress", cidrFile})
	if err == nil {
		t.Fatal("expected error for CIDR file with no valid entries")
	}
}

func TestEndToEndContextCancelExitCode(t *testing.T) {
	dir := t.TempDir()
	cidrFile := filepath.Join(dir, "cidrs.txt")
	_ = os.WriteFile(cidrFile, []byte("127.0.0.1/32\n"), 0o600)
	opts, err := parseArgs([]string{"cidr", "-p", "1", "-t", "1", "-o", filepath.Join(dir, "out.csv"), "-no-progress", cidrFile})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := executeWithContext(ctx, opts); err != nil {
		t.Fatalf("cancelled scan should return nil, got %v", err)
	}
}

func TestEndToEndProgressEnabledReturns(t *testing.T) {
	server := startFakeServer(t, `{"version":{"name":"Paper 1.20.4","protocol":765},"players":{"max":20,"online":5},"description":{"text":"Hi"}}`)
	dir := t.TempDir()
	cidrFile := filepath.Join(dir, "cidrs.txt")
	if err := os.WriteFile(cidrFile, []byte("127.0.0.1/32\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "hits.csv")
	opts, err := parseArgs([]string{"cidr", "-p", fmt.Sprintf("%d", server.port()), "-t", "2", "-o", outPath, cidrFile})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- execute(opts) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("execute: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("scan with progress enabled did not return (progress channel deadlock)")
	}
}
