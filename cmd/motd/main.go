package main

import (
        "bytes"
        "encoding/binary"
        "encoding/json"
        "fmt"
        "io"
        "net"
        "os"
        "strings"
        "time"
        "unicode/utf16"
)

func main() {
        if len(os.Args) < 2 {
                fmt.Println("Usage: go run motd.go <ip:port>")
                return
        }
        target := os.Args[1]
        fmt.Printf("Analyzing %s...\n", target)

        raw, err := getModern(target)
        if err == nil && raw != "" {
                printResult(raw, "Modern (JSON)")
                return
        } else if err != nil && !strings.Contains(err.Error(), "timeout") {
                fmt.Printf("[Debug] Modern failed: %v\n", err)
        }

        raw, err = getLegacy16(target)
        if err == nil && raw != "" {
                printResult(raw, "Legacy (1.6.4)")
                return
        }

        raw, err = getLegacyOld(target)
        if err == nil && raw != "" {
                printResult(raw, "Legacy (Old)")
                return
        }

        fmt.Println("\n[!] Error: All protocols failed. The server might be offline, firewalled, or using a non-standard port.")
}

func printResult(motd string, proto string) {
        fmt.Printf("\n--- FOUND VIA %s ---\n", proto)
        fmt.Println(motd)
        fmt.Println("--------------------------------------------------")
}

func getModern(target string) (string, error) {
        conn, err := net.DialTimeout("tcp", target, 3*time.Second)
        if err != nil { return "", err }
        defer conn.Close()

        host, portStr, _ := net.SplitHostPort(target)
        var port uint16
        fmt.Sscanf(portStr, "%d", &port)

        packageBuf := new(bytes.Buffer)

        hs := new(bytes.Buffer)
        hs.WriteByte(0x00)
        writeVarint(hs, 767)
        writeString(hs, host)
        binary.Write(hs, binary.BigEndian, port)
        writeVarint(hs, 1)

        writeVarint(packageBuf, hs.Len())
        packageBuf.Write(hs.Bytes())

        packageBuf.WriteByte(0x01)
        packageBuf.WriteByte(0x00)

        conn.SetDeadline(time.Now().Add(3 * time.Second))
        conn.Write(packageBuf.Bytes())

        length, err := readVarint(conn)
        if err != nil { return "", err }

        packetID, err := readVarint(conn)
        if err != nil || packetID != 0x00 { return "", fmt.Errorf("invalid packet id") }

        jsonLen, err := readVarint(conn)
        if err != nil { return "", err }

        jsonBytes := make([]byte, jsonLen)
        _, err = io.ReadFull(conn, jsonBytes)
        if err != nil {
                return "", fmt.Errorf("readfull failed at length %d: %v", length, err)
        }

        var result map[string]interface{}
        json.Unmarshal(jsonBytes, &result)
        return parseComponent(result["description"]), nil
}

func getLegacy16(target string) (string, error) {
        conn, err := net.DialTimeout("tcp", target, 3*time.Second)
        if err != nil { return "", err }
        defer conn.Close()
        conn.SetDeadline(time.Now().Add(3 * time.Second))

        conn.Write([]byte{0xFE, 0x01})

        resp := make([]byte, 1024)
        n, err := conn.Read(resp)
        if err != nil || n < 3 || resp[0] != 0xFF { return "", fmt.Errorf("not 1.6") }

        return decodeUTF16(resp[3:n]), nil
}

func getLegacyOld(target string) (string, error) {
        conn, err := net.DialTimeout("tcp", target, 3*time.Second)
        if err != nil { return "", err }
        defer conn.Close()
        conn.Write([]byte{0xFE})

        resp := make([]byte, 1024)
        n, err := conn.Read(resp)
        if err != nil || n < 3 { return "", err }
        return decodeUTF16(resp[3:n]), nil
}

func decodeUTF16(b []byte) string {
        utf := make([]uint16, len(b)/2)
        for i := 0; i < len(utf); i++ {
                utf[i] = binary.BigEndian.Uint16(b[i*2 : i*2+2])
        }
        res := string(utf16.Decode(utf))
        parts := strings.Split(res, "\x00")
        if len(parts) > 1 {
                return parts[len(parts)-3]
        }
        return res
}

func parseComponent(msg interface{}) string {
        switch v := msg.(type) {
        case string:
                return v
        case map[string]interface{}:
                var sb strings.Builder

                if col, ok := v["color"].(string); ok {
                        if strings.HasPrefix(col, "#") {
                                sb.WriteString("{#" + col[1:] + "}")
                        } else {
                                sb.WriteString(colorToCode(col))
                        }
                }

                if b, ok := v["bold"].(bool); ok && b { sb.WriteString("§l") }
                if i, ok := v["italic"].(bool); ok && i { sb.WriteString("§o") }
                if u, ok := v["underlined"].(bool); ok && u { sb.WriteString("§n") }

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
                "reset": "§r",
        }
        if code, ok := codes[strings.ToLower(color)]; ok {
                return code
        }
        return ""
}

func writeVarint(w io.Writer, value int) {
        for {
                temp := byte(value & 0x7F)
                value >>= 7
                if value != 0 { temp |= 0x80 }
                w.Write([]byte{temp})
                if value == 0 { break }
        }
}

func writeString(w io.Writer, str string) {
        writeVarint(w, len(str))
        w.Write([]byte(str))
}

func readVarint(r io.Reader) (int, error) {
        var value int
        var shift int
        b := make([]byte, 1)
        for i := 0; i < 5; i++ {
                _, err := r.Read(b)
                if err != nil { return 0, err }
                value |= int(b[0]&0x7F) << shift
                if (b[0] & 0x80) == 0 { return value, nil }
                shift += 7
        }
        return 0, fmt.Errorf("varint too long")
}
