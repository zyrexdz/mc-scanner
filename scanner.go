package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	bufferSize  = 1428
	timeoutMs   = 1500
	defaultPort = 25565
	maxPlayers  = 1000
)

var webhookURL = os.Getenv("DISCORD_WEBHOOK_URL")

var webhookClient = &http.Client{
	Timeout: 10 * time.Second,
}

var bufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, bufferSize)
		return &b
	},
}

var ispCache sync.Map

var legacyBufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, 2048)
		return &b
	},
}

var hsPool = sync.Pool{
	New: func() interface{} {
		return new(bytes.Buffer)
	},
}

type ErrorType int

const (
	ErrAddressParse ErrorType = iota
	ErrIO
	ErrMalformedResponse
	ErrTimeout
	ErrServerOptOut
)

type ServerType int

const (
	ServerJava ServerType = iota
	ServerNeoForge
	ServerLexForge
	ServerPaper
	ServerSpigot
	ServerBukkit
	ServerPurpur
	ServerFolia
	ServerPufferfish
	ServerVelocity
	ServerLeaves
	ServerWaterfall
	ServerBungeeCord
	ServerThermos
	ServerVanilla
)

type Player struct {
	Name string `json:"name"`
}

type ServerInfo struct {
	VersionName   string   `json:"version_name"`
	Protocol      int      `json:"protocol"`
	MaxPlayers    int      `json:"max_players"`
	OnlinePlayers int      `json:"online_players"`
	Players       []Player `json:"players"`
	PlayerCount   int      `json:"player_count"`
	MOTD          string   `json:"motd"`
	ServerType    ServerType
	Software      string
	Favicon       string `json:"favicon"`
	ISP           string
}

type ThreadData struct {
	OutputFile    *os.File
	MinPlayers    int
	Keywords      []string
	PrintMutex    *sync.Mutex
	TargetServers map[ServerType]bool
	SendWebhook   bool
	VersionRange  string
}

type ScanJob struct {
	IP   uint32
	Port int
}

var (
	totalScanned int64
	totalFound   int64
	totalToScan  int64
	printMutex   sync.Mutex
)

func serverTypeToString(t ServerType) string {
	switch t {
	case ServerNeoForge:
		return "NeoForge"
	case ServerLexForge:
		return "LexForge"
	case ServerPaper:
		return "Paper"
	case ServerSpigot:
		return "Spigot"
	case ServerBukkit:
		return "Bukkit"
	case ServerPurpur:
		return "Purpur"
	case ServerFolia:
		return "Folia"
	case ServerPufferfish:
		return "Pufferfish"
	case ServerVelocity:
		return "Velocity"
	case ServerLeaves:
		return "Leaves"
	case ServerWaterfall:
		return "Waterfall"
	case ServerBungeeCord:
		return "BungeeCord"
	case ServerThermos:
		return "Thermos"
	case ServerVanilla:
		return "Vanilla"
	default:
		return "Java"
	}
}

func stringToServerType(s string) ServerType {
	switch strings.ToLower(s) {
	case "neoforge":
		return ServerNeoForge
	case "lexforge":
		return ServerLexForge
	case "paper":
		return ServerPaper
	case "spigot":
		return ServerSpigot
	case "bukkit":
		return ServerBukkit
	case "purpur":
		return ServerPurpur
	case "folia":
		return ServerFolia
	case "pufferfish":
		return ServerPufferfish
	case "velocity":
		return ServerVelocity
	case "leaves":
		return ServerLeaves
	case "waterfall":
		return ServerWaterfall
	case "bungeecord":
		return ServerBungeeCord
	case "thermos":
		return ServerThermos
	case "vanilla":
		return ServerVanilla
	default:
		return ServerJava
	}
}

func detectServerType(versionName, motd string) ServerType {
	terms := []struct {
		term string
		t    ServerType
	}{
		{"Paper", ServerPaper},
		{"Spigot", ServerSpigot},
		{"Bukkit", ServerBukkit},
		{"Purpur", ServerPurpur},
		{"Folia", ServerFolia},
		{"Pufferfish", ServerPufferfish},
		{"Velocity", ServerVelocity},
		{"Leaves", ServerLeaves},
		{"Waterfall", ServerWaterfall},
		{"BungeeCord", ServerBungeeCord},
		{"Thermos", ServerThermos},
		{"NeoForge", ServerNeoForge},
		{"LexForge", ServerLexForge},
	}
	for _, term := range terms {
		if strings.Contains(versionName, term.term) || strings.Contains(motd, term.term) {
			return term.t
		}
	}
	return ServerVanilla
}

func getISP(ip string) string {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return "Unknown"
	}

	revIP := fmt.Sprintf("%s.%s.%s.%s.origin.asn.cymru.com", parts[3], parts[2], parts[1], parts[0])
	txts, err := net.LookupTXT(revIP)
	if err != nil || len(txts) == 0 {
		return "Unknown"
	}

	asnParts := strings.Split(txts[0], "|")
	if len(asnParts) == 0 {
		return "Unknown"
	}
	asn := strings.TrimSpace(strings.Split(strings.TrimSpace(asnParts[0]), " ")[0])

	if cached, ok := ispCache.Load(asn); ok {
		return cached.(string)
	}

	txts2, err := net.LookupTXT("AS" + asn + ".asn.cymru.com")
	if err != nil || len(txts2) == 0 {
		ispCache.Store(asn, "Unknown")
		return "Unknown"
	}

	ispParts := strings.Split(txts2[0], "|")
	if len(ispParts) < 5 {
		ispCache.Store(asn, "Unknown")
		return "Unknown"
	}

	isp := strings.TrimSpace(ispParts[4])
	ispCache.Store(asn, isp)
	return isp
}

func parseCIDR(cidr string) (uint32, uint32, error) {
	parts := strings.Split(cidr, "/")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid CIDR format")
	}
	ipStr, prefixStr := parts[0], parts[1]
	prefix, err := strconv.Atoi(prefixStr)
	if err != nil || prefix < 0 || prefix > 32 {
		return 0, 0, fmt.Errorf("invalid prefix")
	}
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return 0, 0, fmt.Errorf("invalid IP")
	}
	ipInt := binary.BigEndian.Uint32(ip)
	mask := uint32(0xffffffff) << (32 - prefix)
	startIP := ipInt & mask
	endIP := startIP + (1 << (32 - prefix)) - 1
	return startIP, endIP, nil
}

func parseIPStr(ipStr string) (uint32, error) {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return 0, fmt.Errorf("invalid IP")
	}
	return binary.BigEndian.Uint32(ip), nil
}

func writeVarint(buf *bytes.Buffer, value int) {
	for {
		temp := byte(value & 0x7F)
		value >>= 7
		if value != 0 {
			temp |= 0x80
		}
		buf.WriteByte(temp)
		if value == 0 {
			break
		}
	}
}

func writeString(buf *bytes.Buffer, str string) {
	writeVarint(buf, len(str))
	buf.WriteString(str)
}

func ipToString(ip uint32) string {
	buf := make([]byte, 0, 15)
	buf = strconv.AppendUint(buf, uint64(ip>>24), 10)
	buf = append(buf, '.')
	buf = strconv.AppendUint(buf, uint64((ip>>16)&0xFF), 10)
	buf = append(buf, '.')
	buf = strconv.AppendUint(buf, uint64((ip>>8)&0xFF), 10)
	buf = append(buf, '.')
	buf = strconv.AppendUint(buf, uint64(ip&0xFF), 10)
	return string(buf)
}

func ipPortToString(ip uint32, port int) string {
	buf := make([]byte, 0, 21)
	buf = strconv.AppendUint(buf, uint64(ip>>24), 10)
	buf = append(buf, '.')
	buf = strconv.AppendUint(buf, uint64((ip>>16)&0xFF), 10)
	buf = append(buf, '.')
	buf = strconv.AppendUint(buf, uint64((ip>>8)&0xFF), 10)
	buf = append(buf, '.')
	buf = strconv.AppendUint(buf, uint64(ip&0xFF), 10)
	buf = append(buf, ':')
	buf = strconv.AppendUint(buf, uint64(port), 10)
	return string(buf)
}

func decodeVarint(data []byte) (int, int, error) {
	var value int
	var shift int
	for i, b := range data {
		if i >= 5 {
			return 0, 0, fmt.Errorf("varint too long")
		}
		value |= int(b&0x7F) << shift
		if (b & 0x80) == 0 {
			return value, i + 1, nil
		}
		shift += 7
	}
	return 0, 0, fmt.Errorf("incomplete varint")
}

func simplePing(conn net.Conn, ipStr string, port int) (string, error) {
	conn.SetDeadline(time.Now().Add(timeoutMs * time.Millisecond))

	hs := hsPool.Get().(*bytes.Buffer)
	hs.Reset()
	defer hsPool.Put(hs)

	hs.WriteByte(0x00)
	writeVarint(hs, 767)
	writeString(hs, ipStr)
	binary.Write(hs, binary.BigEndian, uint16(port))
	writeVarint(hs, 1)

	out := hsPool.Get().(*bytes.Buffer)
	out.Reset()
	defer hsPool.Put(out)

	writeVarint(out, hs.Len())
	out.Write(hs.Bytes())
	out.Write([]byte{0x01, 0x00})

	conn.Write(out.Bytes())

	bufPtr := bufPool.Get().(*[]byte)
	buf := *bufPtr
	defer bufPool.Put(bufPtr)

	n, err := conn.Read(buf)
	if err != nil || n < 2 {
		return "", fmt.Errorf("short read")
	}

	data := buf[:n]
	offset := 0

	_, nVarint, err := decodeVarint(data[offset:])
	if err != nil || offset+nVarint > len(data) {
		return "", err
	}
	offset += nVarint

	if offset >= len(data) {
		return "", fmt.Errorf("no packet id")
	}
	offset++

	if offset >= len(data) {
		return "", fmt.Errorf("no json len")
	}
	jsonLen, nVarint, err := decodeVarint(data[offset:])
	if err != nil || offset+nVarint > len(data) {
		return "", err
	}
	offset += nVarint

	if offset > len(data) {
		return "", fmt.Errorf("malformed packet")
	}

	if jsonLen < 0 || jsonLen > 1048576 {
		return "", fmt.Errorf("malformed packet: invalid json length")
	}

	allocLen := jsonLen
	if allocLen < len(data[offset:]) {
		allocLen = len(data[offset:])
	}

	fullData := make([]byte, len(data[offset:]), allocLen)
	copy(fullData, data[offset:])

	for len(fullData) < jsonLen {
		extra := make([]byte, bufferSize)
		en, err := conn.Read(extra)
		if err != nil && err != io.EOF {
			break
		}
		if en == 0 {
			break
		}
		fullData = append(fullData, extra[:en]...)
	}

	if len(fullData) > jsonLen {
		fullData = fullData[:jsonLen]
	}

	return string(fullData), nil
}

func legacyPing(conn net.Conn) (string, error) {
	conn.SetDeadline(time.Now().Add(timeoutMs * time.Millisecond))
	conn.Write([]byte{0xFE, 0x01})

	bufPtr := legacyBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer legacyBufPool.Put(bufPtr)

	n, err := conn.Read(buf)
	if err != nil || n < 3 || buf[0] != 0xFF {
		return "", fmt.Errorf("invalid legacy response")
	}

	raw := string(buf[3:n])
	parts := strings.Split(raw, "\x00")

	if len(parts) >= 6 {
		return fmt.Sprintf("LEGACY|%s|%s|%s|%s", parts[2], parts[3], parts[4], parts[5]), nil
	}

	return "", fmt.Errorf("unrecognized legacy format")
}

type version struct {
	Name     string `json:"name"`
	Protocol int    `json:"protocol"`
}

type players struct {
	Max    int      `json:"max"`
	Online int      `json:"online"`
	Sample []Player `json:"sample"`
}

type description struct {
	Text string `json:"text"`
}

type response struct {
	Version     version     `json:"version"`
	Players     players     `json:"players"`
	Description interface{} `json:"description"`
	Favicon     string      `json:"favicon"`
}

func parseResponse(resp string, isLegacy bool) (ServerInfo, error) {
	var info ServerInfo

	if isLegacy && strings.HasPrefix(resp, "LEGACY|") {
		bits := strings.Split(resp, "|")
		if len(bits) < 5 {
			return info, fmt.Errorf("bad legacy")
		}

		info.VersionName = strings.ReplaceAll(bits[1], "\x00", "")
		info.MOTD = strings.ReplaceAll(bits[2], "\x00", "")
		info.OnlinePlayers, _ = strconv.Atoi(strings.ReplaceAll(bits[3], "\x00", ""))
		info.MaxPlayers, _ = strconv.Atoi(strings.ReplaceAll(bits[4], "\x00", ""))

		info.ServerType = detectServerType(info.VersionName, info.MOTD)
		info.Software = serverTypeToString(info.ServerType)
		return info, nil
	}

	var r response
	if err := json.Unmarshal([]byte(resp), &r); err != nil {
		return info, err
	}

	info.VersionName = r.Version.Name
	info.Protocol = r.Version.Protocol
	info.MaxPlayers = r.Players.Max
	info.OnlinePlayers = r.Players.Online

	for _, p := range r.Players.Sample {
		if len(p.Name) > 0 && info.PlayerCount < maxPlayers {
			info.Players = append(info.Players, Player{Name: p.Name})
			info.PlayerCount++
		}
	}

	info.MOTD = parseComponent(r.Description)

	info.ServerType = detectServerType(info.VersionName, info.MOTD)
	info.Software = serverTypeToString(info.ServerType)
	return info, nil
}

func parseComponent(msg interface{}) string {
	switch v := msg.(type) {
	case string:
		return v
	case map[string]interface{}:
		var sb strings.Builder
		if col, ok := v["color"].(string); ok {
			if strings.HasPrefix(col, "#") {
				sb.WriteString("{#" + strings.ToUpper(col[1:]) + "}")
			} else {
				sb.WriteString(colorToCode(col))
			}
		}
		if b, ok := v["bold"].(bool); ok && b {
			sb.WriteString("§l")
		}
		if t, ok := v["text"].(string); ok {
			sb.WriteString(t)
		}
		if extra, ok := v["extra"].([]interface{}); ok {
			for _, e := range extra {
				sb.WriteString(parseComponent(e))
			}
		}
		return sb.String()
	case []interface{}:
		var sb strings.Builder
		for _, e := range v {
			sb.WriteString(parseComponent(e))
		}
		return sb.String()
	default:
		return ""
	}
}

func colorToCode(color string) string {
	codes := map[string]string{
		"black": "§0", "dark_blue": "§1", "dark_green": "§2", "dark_aqua": "§3",
		"dark_red": "§4", "dark_purple": "§5", "gold": "§6", "gray": "§7",
		"dark_gray": "§8", "blue": "§9", "green": "§a", "aqua": "§b",
		"red": "§c", "light_purple": "§d", "yellow": "§e", "white": "§f",
	}
	return codes[strings.ToLower(color)]
}

func motdToANSI(motd string) string {
	replacements := map[string]string{
		"§0": "\033[30m", // Black
		"§1": "\033[34m", // Dark Blue
		"§2": "\033[32m", // Dark Green
		"§3": "\033[36m", // Dark Aqua
		"§4": "\033[31m", // Dark Red
		"§5": "\033[35m", // Dark Purple
		"§6": "\033[33m", // Gold
		"§7": "\033[37m", // Gray
		"§8": "\033[90m", // Dark Gray
		"§9": "\033[94m", // Blue
		"§a": "\033[92m", // Green
		"§b": "\033[96m", // Aqua
		"§c": "\033[91m", // Red
		"§d": "\033[95m", // Light Purple
		"§e": "\033[93m", // Yellow
		"§f": "\033[97m", // White
		"§l": "\033[1m",  // Bold
		"§m": "\033[9m",  // Strikethrough
		"§n": "\033[4m",  // Underline
		"§o": "\033[3m",  // Italic
		"§r": "\033[0m",  // Reset
	}

	res := motd
	for k, v := range replacements {
		res = strings.ReplaceAll(res, k, v)
	}

	// GNU Screen breaks on truecolor \033[38;2;... so we strip the hex tags entirely
	re := regexp.MustCompile(`\{#([0-9A-Fa-f]{6})\}`)
	res = re.ReplaceAllString(res, "")

	return res + "\033[0m"
}

func sendDiscordWebhook(info ServerInfo, ip string, port int) error {
	thumbnailURL := ""
	switch info.ServerType {
	case ServerNeoForge:
		thumbnailURL = "https://images.opencollective.com/neoforged/ec5f2ea/logo/256.png"
	case ServerLexForge:
		thumbnailURL = "https://encrypted-tbn0.gstatic.com/images?q=tbn:ANd9GcSUs55nkjiEFR-2RL9nfedkXcYZCAcWNlfLpg&s"
	case ServerPaper:
		thumbnailURL = "https://avatars.githubusercontent.com/u/7608950?v=4"
	case ServerSpigot:
		thumbnailURL = "https://avatars.githubusercontent.com/u/4350249?s=280&v=4"
	case ServerBukkit:
		thumbnailURL = "https://scalacube.com/images/store/minecraft/bukkit.png"
	case ServerPurpur:
		thumbnailURL = "https://encrypted-tbn0.gstatic.com/images?q=tbn:ANd9GcQ8FlqhlA9V0LDr7C2ODc1AuNAnKfavAPA1sA&s"
	case ServerFolia:
		thumbnailURL = "https://cdn.apexminecrafthosting.com/img/uploads/2023/05/03204606/Folia-Logo.png"
	case ServerPufferfish:
		thumbnailURL = "https://docs.pufferfish.host/content/images/2022/03/PufferFish---Exposicion---17---BorderAndBg-1.png"
	case ServerVelocity:
		thumbnailURL = "https://encrypted-tbn0.gstatic.com/images?q=tbn:ANd9GcT3OWGnXVMjqDOxEz9K3kwXb2MfAxEfnSjV741AZey5ielFMmmMub8qK7NUAKygwwXSO8s&usqp=CAU"
	case ServerLeaves:
		thumbnailURL = "https://www.leafmc.one/logo.svg"
	case ServerWaterfall:
		thumbnailURL = "https://encrypted-tbn0.gstatic.com/images?q=tbn:ANd9GcSUs55nkjiEFR-2RL9nfedkXcYZCAcWNlfLpg&s"
	case ServerBungeeCord:
		thumbnailURL = "https://proxy.spigotmc.org/0e97ad6ff9f812673c4274b355fb5aa8289bc6e9/687474703a2f2f692e696d6775722e636f6d2f4d41673272324a2e706e67"
	case ServerThermos:
		thumbnailURL = "https://avatars.githubusercontent.com/u/17219471?s=48&v=4"
	case ServerVanilla:
		thumbnailURL = "https://minecraft.wiki/images/Grass_Block_JE7_BE6.png"
	default:
		thumbnailURL = "https://minecraft.wiki/images/Grass_Block_JE7_BE6.png"
	}
	embed := map[string]interface{}{
		"title": "New Minecraft Server Discovered",
		"color": 5763719,
		"fields": []map[string]interface{}{
			{"name": "IP:Port", "value": fmt.Sprintf("`%s:%d`", ip, port), "inline": true},
			{"name": "ISP", "value": fmt.Sprintf("`%s`", info.ISP), "inline": true},
			{"name": "Software", "value": fmt.Sprintf("`%s`", info.Software), "inline": true},
			{"name": "Version", "value": fmt.Sprintf("`%s`", info.VersionName), "inline": true},
			{"name": "Protocol", "value": fmt.Sprintf("`%d`", info.Protocol), "inline": true},
			{"name": "Players", "value": fmt.Sprintf("`%d/%d`", info.OnlinePlayers, info.MaxPlayers), "inline": true},
			{"name": "MOTD", "value": fmt.Sprintf("`%s`", info.MOTD)},
		},
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"thumbnail": map[string]string{
			"url": thumbnailURL,
		},
	}
	payload := map[string][]map[string]interface{}{
		"embeds": {embed},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal payload: %w", err)
	}

	req, err := http.NewRequest("POST", webhookURL, bytes.NewBuffer(body))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := webhookClient.Do(req)
	if err != nil {
		return fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()
	return nil
}

func matchesKeywords(motd string, keywords []string) bool {
	if len(keywords) == 0 {
		return true
	}
	for _, keyword := range keywords {
		if strings.Contains(motd, keyword) {
			return true
		}
	}
	return false
}

func matchesServerType(serverType ServerType, targetServers map[ServerType]bool) bool {
	if len(targetServers) == 0 {
		return true
	}
	return targetServers[serverType]
}

func matchesVersionRange(versionName, versionRange string) bool {
	if versionRange == "all" {
		return true
	}
	versionParts := strings.Split(versionRange, "-")
	if len(versionParts) != 2 {
		return false
	}
	startVersion := strings.TrimSpace(versionParts[0])
	endVersion := strings.TrimSpace(versionParts[1])
	versionName = strings.TrimSpace(versionName)

	if startVersion == endVersion {
		return strings.Contains(versionName, startVersion)
	}

	startParts := strings.Split(startVersion, ".")
	endParts := strings.Split(endVersion, ".")
	versionParts = strings.Split(versionName, ".")

	if len(startParts) < 2 || len(endParts) < 2 || len(versionParts) < 2 {
		return false
	}

	startMajor, _ := strconv.Atoi(startParts[0])
	startMinor, _ := strconv.Atoi(startParts[1])
	endMajor, _ := strconv.Atoi(endParts[0])
	endMinor, _ := strconv.Atoi(endParts[1])

	versionMajor, err := strconv.Atoi(versionParts[0])
	if err != nil {
		return false
	}
	versionMinor, err := strconv.Atoi(versionParts[1])
	if err != nil {
		return false
	}

	if versionMajor < startMajor || versionMajor > endMajor {
		return false
	}
	if versionMajor == startMajor && versionMinor < startMinor {
		return false
	}
	if versionMajor == endMajor && versionMinor > endMinor {
		return false
	}
	return true
}

func scanWorker(data *ThreadData, jobs <-chan ScanJob, wg *sync.WaitGroup) {
	defer wg.Done()

	for job := range jobs {
		atomic.AddInt64(&totalScanned, 1)

		addrStr := ipPortToString(job.IP, job.Port)

		conn, err := net.DialTimeout("tcp", addrStr, timeoutMs*time.Millisecond)
		if err != nil {
			continue
		}

		ipStr := ipToString(job.IP)
		isLegacy := false

		resp, err := simplePing(conn, ipStr, job.Port)
		conn.Close()

		if err != nil {
			conn2, err2 := net.DialTimeout("tcp", addrStr, timeoutMs*time.Millisecond)
			if err2 != nil {
				continue
			}
			resp, err = legacyPing(conn2)
			conn2.Close()
			isLegacy = true

			if err != nil {
				continue
			}
		}

		info, err := parseResponse(resp, isLegacy)
		if err != nil {
			continue
		}

		if info.OnlinePlayers >= data.MinPlayers &&
			!strings.Contains(info.MOTD, "§b§d§f§d§b") &&
			matchesKeywords(info.MOTD, data.Keywords) &&
			matchesServerType(info.ServerType, data.TargetServers) &&
			matchesVersionRange(info.VersionName, data.VersionRange) {

			info.ISP = getISP(ipStr)
			atomic.AddInt64(&totalFound, 1)

			data.PrintMutex.Lock()
			fmt.Print("\r\033[K")

			playerList := "None"
			if info.PlayerCount > 0 {
				names := make([]string, 0, info.PlayerCount)
				for _, p := range info.Players {
					names = append(names, p.Name)
				}
				playerList = strings.Join(names, ", ")
			}

			fmt.Printf(
				"\n\033[1;34m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m\n"+
					"\033[1;32m 🎯 \033[1;36m%s:%d\033[0m\n"+
					"\033[1;30m ├─ \033[1;37mISP:      \033[0;36m%s\033[0m\n"+
					"\033[1;30m ├─ \033[1;37mVersion:  \033[0;32m%s \033[1;30m(%d)\033[0m\n"+
					"\033[1;30m ├─ \033[1;37mSoftware: \033[0;33m%s\033[0m\n"+
					"\033[1;30m ├─ \033[1;37mPlayers:  \033[0;35m%d/%d\033[0m\n"+
					"\033[1;30m ├─ \033[1;37mNames:    \033[0;36m%s\033[0m\n"+
					"\033[1;30m └─ \033[1;37mMOTD:\033[0m\n%s\n",
				ipStr, job.Port,
				info.ISP,
				motdToANSI(info.VersionName), info.Protocol,
				info.Software,
				info.OnlinePlayers, info.MaxPlayers,
				motdToANSI(playerList),
				motdToANSI(info.MOTD),
			)

			fmt.Fprintf(data.OutputFile, "%s:%d,%s,%d,%d,%d,%s,%s,%s,%s\n",
				ipStr, job.Port, info.VersionName, info.Protocol, info.OnlinePlayers, info.MaxPlayers, playerList, info.MOTD, info.Software, info.ISP)

			data.PrintMutex.Unlock()

			if data.SendWebhook {
				go sendDiscordWebhook(info, ipStr, job.Port)
			}
		}
	}
}

func printUsage() {
	log.Printf("Usage (CIDR):    %s cidr <cidr_file> <output_file> <threads> <port_range> <min_players> <version_range> <software_types> [keyword_file]\n", os.Args[0])
	log.Printf("Usage (Masscan): %s masscan <masscan_file> <output_file> <threads> <min_players> <version_range> <software_types> [keyword_file]\n", os.Args[0])
	log.Printf("Usage (Pipe):    %s pipe <output_file> <threads> <min_players> <version_range> <software_types> [keyword_file]\n", os.Args[0])
	os.Exit(1)
}

func loadKeywords(path string) []string {
	var kws []string
	kf, err := os.Open(path)
	if err == nil {
		ks := bufio.NewScanner(kf)
		for ks.Scan() {
			kws = append(kws, strings.TrimSpace(ks.Text()))
		}
		kf.Close()
	}
	return kws
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
	}

	mode := strings.ToLower(os.Args[1])

	var inputFile, outputPath, portRange, versionRange, softwareArg string
	var threads, minPlayers int
	var keywords []string
	sendWebhook := true

	if mode == "cidr" {
		if len(os.Args) < 9 || len(os.Args) > 10 {
			printUsage()
		}
		inputFile = os.Args[2]
		outputPath = os.Args[3]
		threads, _ = strconv.Atoi(os.Args[4])
		portRange = os.Args[5]
		minPlayers, _ = strconv.Atoi(os.Args[6])
		versionRange = os.Args[7]
		softwareArg = strings.ToLower(os.Args[8])
		if len(os.Args) == 10 {
			keywords = loadKeywords(os.Args[9])
		}
	} else if mode == "masscan" {
		if len(os.Args) < 8 || len(os.Args) > 9 {
			printUsage()
		}
		inputFile = os.Args[2]
		outputPath = os.Args[3]
		threads, _ = strconv.Atoi(os.Args[4])
		minPlayers, _ = strconv.Atoi(os.Args[5])
		versionRange = os.Args[6]
		softwareArg = strings.ToLower(os.Args[7])
		if len(os.Args) == 9 {
			keywords = loadKeywords(os.Args[8])
		}
	} else if mode == "pipe" {
		if len(os.Args) < 7 || len(os.Args) > 8 {
			printUsage()
		}
		outputPath = os.Args[2]
		threads, _ = strconv.Atoi(os.Args[3])
		minPlayers, _ = strconv.Atoi(os.Args[4])
		versionRange = os.Args[5]
		softwareArg = strings.ToLower(os.Args[6])
		if len(os.Args) == 8 {
			keywords = loadKeywords(os.Args[7])
		}
	} else {
		printUsage()
	}

	targetServers := make(map[ServerType]bool)
	if softwareArg != "all" {
		for _, s := range strings.Split(softwareArg, ",") {
			targetServers[stringToServerType(strings.TrimSpace(s))] = true
		}
	}

	var cidrList []string
	var portStart, portEnd int

	if mode == "cidr" {
		portStart, portEnd = defaultPort, defaultPort
		if strings.Contains(portRange, "-") {
			parts := strings.Split(portRange, "-")
			portStart, _ = strconv.Atoi(parts[0])
			portEnd, _ = strconv.Atoi(parts[1])
		}

		fmt.Print("\033[36mCalculating total IPs...\033[0m")
		cf, err := os.Open(inputFile)
		if err != nil {
			log.Fatal(err)
		}
		scanner := bufio.NewScanner(cf)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			cidrList = append(cidrList, line)
			s, e, err := parseCIDR(line)
			if err == nil {
				totalToScan += int64((e - s + 1) * uint32(portEnd-portStart+1))
			}
		}
		cf.Close()
		fmt.Printf(" Done. Total: \033[33m%d\033[0m tasks.\n", totalToScan)
	}

	outputFile, err := os.Create(outputPath)
	if err != nil {
		log.Fatal(err)
	}
	defer outputFile.Close()

	threadData := &ThreadData{
		OutputFile:    outputFile,
		MinPlayers:    minPlayers,
		Keywords:      keywords,
		PrintMutex:    &printMutex,
		TargetServers: targetServers,
		SendWebhook:   sendWebhook,
		VersionRange:  versionRange,
	}

	startTime := time.Now()

	go func() {
		ticker := time.NewTicker(200 * time.Millisecond)
		for range ticker.C {
			scanned := atomic.LoadInt64(&totalScanned)
			found := atomic.LoadInt64(&totalFound)
			if scanned == 0 {
				continue
			}

			elapsed := time.Since(startTime).Seconds()
			ipsPerSec := float64(scanned) / elapsed

			if mode == "cidr" && totalToScan > 0 {
				remaining := totalToScan - scanned
				etaSecs := int(float64(remaining) / ipsPerSec)
				etaStr := fmt.Sprintf("%02d:%02d:%02d", etaSecs/3600, (etaSecs%3600)/60, etaSecs%60)

				fmt.Printf("\r\033[KAttempts: \033[33m%d\033[0m | Servers: \033[32m%d\033[0m | IPs/s: \033[36m%.2f\033[0m | ETA: \033[35m%s\033[0m | %d/%d",
					scanned, found, ipsPerSec, etaStr, scanned, totalToScan)
			} else {
				fmt.Printf("\r\033[KAttempts: \033[33m%d\033[0m | Servers: \033[32m%d\033[0m | IPs/s: \033[36m%.2f\033[0m",
					scanned, found, ipsPerSec)
			}
		}
	}()

	var wg sync.WaitGroup
	// Massive buffer to prevent masscan's receive thread from blocking when piped
	jobs := make(chan ScanJob, 1000000)

	for i := 0; i < threads; i++ {
		wg.Add(1)
		go scanWorker(threadData, jobs, &wg)
	}

	if mode == "cidr" {
		for _, cidr := range cidrList {
			startIP, endIP, _ := parseCIDR(cidr)
			for ip := startIP; ip <= endIP; ip++ {
				for port := portStart; port <= portEnd; port++ {
					jobs <- ScanJob{IP: ip, Port: port}
				}
			}
		}
	} else {
		var in *os.File
		if mode == "masscan" {
			in, err = os.Open(inputFile)
			if err != nil {
				log.Fatal(err)
			}
			defer in.Close()
		} else {
			in = os.Stdin
		}

		seenJobs := make(map[uint64]bool)
		scanner := bufio.NewScanner(in)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if strings.HasPrefix(line, "#") {
				continue
			}
			if strings.HasPrefix(line, "open tcp ") {
				// Format: open tcp 25565 1.1.1.1 1711234567
				parts := strings.Split(line, " ")
				if len(parts) >= 4 {
					port, _ := strconv.Atoi(parts[2])
					ipUint, err := parseIPStr(parts[3])
					if err == nil {
						key := (uint64(ipUint) << 16) | uint64(port)
						if !seenJobs[key] {
							seenJobs[key] = true
							jobs <- ScanJob{IP: ipUint, Port: port}
						}
					}
				}
			} else if strings.HasPrefix(line, "Discovered open port ") {
				// Format: Discovered open port 25565/tcp on 1.1.1.1
				parts := strings.Split(line, " ")
				if len(parts) >= 6 {
					portStr := strings.Split(parts[3], "/")[0]
					port, _ := strconv.Atoi(portStr)
					ipUint, err := parseIPStr(parts[5])
					if err == nil {
						key := (uint64(ipUint) << 16) | uint64(port)
						if !seenJobs[key] {
							seenJobs[key] = true
							jobs <- ScanJob{IP: ipUint, Port: port}
						}
					}
				}
			}
		}
	}

	close(jobs)
	wg.Wait()
	fmt.Printf("\n\n\033[32mScan complete. Total Found: %d\033[0m\n", totalFound)
}

func isValidVersionFormat(version string) bool {
	parts := strings.Split(version, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return false
	}
	for _, part := range parts {
		if _, err := strconv.Atoi(part); err != nil {
			return false
		}
	}
	return true
}
