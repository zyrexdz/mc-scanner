<div align="center">

# Go MC Scanner

<strong>Blazing-fast Minecraft server scanner written in Go.</strong><br/>
Masscan pipe support · every version from 1.0.0 to 26.4.1 · software detection · MOTD parser · player tracker · CSV output

[![Go](https://img.shields.io/badge/Go-1.21+-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)
[![Release](https://img.shields.io/github/v/release/zyrexdz/mc-scanner?style=for-the-badge&color=brightgreen)](https://github.com/zyrexdz/mc-scanner/releases)
[![Stars](https://img.shields.io/github/stars/zyrexdz/mc-scanner?style=for-the-badge&color=yellow)](https://github.com/zyrexdz/mc-scanner/stargazers)
[![Build](https://img.shields.io/github/actions/workflow/status/zyrexdz/mc-scanner/ci.yml?style=for-the-badge)](https://github.com/zyrexdz/mc-scanner/actions)

<img src="assets/terminal.png" alt="mc-scanner scanning Hetzner ranges" width="820"/>

</div>

---

## Why Go MC Scanner

Port scanners like Masscan and ZMap find open TCP ports at wire speed, but they do not speak the Minecraft protocol. **Go MC Scanner** does.

- **Plug into masscan**: pipe its output straight into the scanner, or feed it a masscan file
- **Scan CIDR ranges**: whole subnets, port ranges, thousands of concurrent workers
- **Detect the server software**: Paper, Spigot, Velocity, Forge, NeoForge, Fabric, Purpur, Vanilla and more
- **Parse the MOTD**: full JSON text component support with colours, hex colours and ANSI rendering
- **Know every version**: built-in protocol table from 1.0.0 through 26.4.1 (protocol 779)
- **Track players**: online count, max players and sample player names
- **Filter everything**: by version range, software type, minimum players, or MOTD keywords
- **Get clean results**: proper quoted CSV with a header row, ready for Excel or a script
- **Optional extras**: ISPs via ASN lookup, Discord webhook alerts, progress + ETA

---

## Quick start

### 1. Download a binary

Grab the latest release for your platform from [**Releases**](https://github.com/zyrexdz/mc-scanner/releases):

| Platform | File |
| --- | --- |
| Linux x86_64 | `mc-scanner_vX.X.X_linux_amd64.tar.gz` |
| Linux arm64 | `mc-scanner_vX.X.X_linux_arm64.tar.gz` |
| Windows x86_64 | `mc-scanner_vX.X.X_windows_amd64.zip` |
| Windows arm64 | `mc-scanner_vX.X.X_windows_arm64.zip` |
| macOS x86_64 | `mc-scanner_vX.X.X_darwin_amd64.tar.gz` |
| macOS arm64 | `mc-scanner_vX.X.X_darwin_arm64.tar.gz` |

Every archive contains both `mc-scanner` and the `motd` inspector.

### 2. Or build from source

```bash
git clone https://github.com/zyrexdz/mc-scanner.git
cd mc-scanner
./build.sh          # checks, builds for your machine, cross-compiles release archives
```

Works on Debian/Ubuntu, other Linux distros, macOS and Windows (Git Bash).  
No Go installed? `build.sh` downloads a checksum-verified Go toolchain automatically.

Other build commands:

```bash
./build.sh host     # checks + builds for this machine only
./build.sh dist     # cross-compiles all platforms into dist/
./build.sh check    # gofmt, go vet, tests -race, go build
./build.sh clean    # remove build/ and dist/
```

---

## Usage

```text
mc-scanner cidr     [flags] <cidr_file>
mc-scanner masscan  [flags] <masscan_file>
mc-scanner pipe     [flags]            (reads masscan output from stdin)
```

### Scan a CIDR range

```bash
echo "116.202.0.0/16" > my_cidrs.txt
./mc-scanner cidr -p 25565 -t 20000 -o hits.csv my_cidrs.txt
```

### Stream masscan output live (fastest)

```bash
masscan 0.0.0.0/0 -p 25565 --rate 1000000 --retries 2 -oL - 2>/dev/null \
  | ./mc-scanner pipe -t 20000 -o hits.csv
```

### Scan a saved masscan file

```bash
./mc-scanner masscan -t 20000 -o hits.csv masscan_output.txt
```

### Filter what you keep

```bash
# Only Paper or Spigot servers running version 1.20 - 1.21, with at least 5 players
./mc-scanner cidr -version 1.20-1.21 -software paper,spigot -min 5 -t 20000 -o hits.csv my_cidrs.txt

# Only servers on the latest version
./mc-scanner cidr -version latest -o hits.csv my_cidrs.txt

# Only servers whose MOTD contains a keyword
./mc-scanner cidr -keywords keywords.txt -o hits.csv my_cidrs.txt
```

### Inspect one server

```bash
./motd play.hypixel.net
./motd --json play.hypixel.net:25565
./motd --timeout 5000 1.2.3.4:25565
```

<img src="assets/motd.png" alt="motd inspector output" width="680"/>

---

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-o file` | `hits.csv` | Output CSV file |
| `-t n` | `200` | Concurrent workers (1-20000) |
| `-p range` | `25565` | Port or port range, e.g. `25565` or `25565-25575` (cidr mode) |
| `-min n` | `0` | Minimum online players |
| `-version range` | `all` | `all`, `1.20.4`, `1.20-1.21`, `1.20-`, `-1.12.2`, `latest` |
| `-software list` | `all` | Comma separated: `paper,spigot,velocity` or `all` |
| `-keywords file` | none | One MOTD keyword per line (case-insensitive, `#` comments ok) |
| `-timeout ms` | `1500` | Connection timeout (100-60000) |
| `-protocol n` | latest | Handshake protocol number (default 779) |
| `-hostname name` | target IP | Hostname sent in the handshake |
| `-isp` | off | Resolve hosting ISP via Team Cymru DNS (slower) |
| `-webhook` | off | Send Discord alerts (needs `DISCORD_WEBHOOK_URL`) |
| `-no-progress` | off | Disable the live progress line |
| `-list-versions` | - | Print all supported versions and protocols |

Flags work before or after the input file.

**Server types:** `java`, `vanilla`, `paper`, `spigot`, `bukkit`, `purpur`, `folia`, `pufferfish`, `velocity`, `leaves`, `waterfall`, `bungeecord`, `thermos`, `neoforge`, `lexforge`, `forge`, `fabric`, `quilt`.

---

## Output

The CSV has a header row followed by one row per hit:

```csv
address,version,protocol,online,max,players,motd,software,isp
116.202.4.27:25565,Mindestens 26.3,777,133,134,,"MINEVALE.DE  CityBuild (26.3)",LexForge,Unknown
116.202.9.142:25565,1.7.10,5,326,800,"Serjic1337, olen1337, uliata2011",LavaCraft,Vanilla,Unknown
```

MOTDs and player lists are properly quoted, so commas, quotes and newlines never break the file.

---

## Performance

Real world results on a **1 vCPU** VPS scanning Hetzner ranges (3.2M IPs):

| Workers | Timeout | Attempts/s | CPU |
| --- | --- | --- | --- |
| 1,000 | 1500 ms | 667/s | ~5% |
| 5,000 | 1500 ms | 3,573/s | ~25% |
| 15,000 | 1500 ms | 10,135/s | ~70% |
| 20,000 | 1500 ms | 12,274/s | 95% |
| 20,000 | 500 ms | 14,175/s | 95% |

A 5-minute Hetzner scan found **4,414 servers** (Vanilla 2154, Paper 1161, Velocity 468, LexForge 406, Purpur 90, Spigot 81) in 3.72M attempts.

**Tuning tips**

- Throughput scales with workers until the CPU saturates, then more workers do nothing
- One core handles ~12-13k attempts/s; more cores scale roughly linearly
- Raise `ulimit -n` (file descriptors) if you use more than ~1000 workers
- A shorter `-timeout` finds faster but misses slow servers; 1500 ms is a safe default

---

## Discord Alerts

```bash
export DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/..."
./mc-scanner pipe -webhook -t 20000 -o hits.csv
```

Alerts are rate-limited, retried on 429, and sent from a bounded queue.

---

## How it works

1. **Input**: enumerate targets from a CIDR file, a masscan file, or stdin
2. **Dial**: a pool of workers opens TCP connections with a timeout
3. **Ping**: sends the modern Minecraft status request; falls back to the 1.6 legacy ping and the pre-1.4 format
4. **Parse**: extracts version, protocol, MOTD (JSON components + colours), players, software
5. **Filter**: applies min players, version range, software type and keyword filters
6. **Output**: prints colourised hits and writes proper CSV rows

---

## Testing

```bash
go test ./...          # 55 tests, including fake modern and legacy servers
go test -race ./...
go vet ./...
gofmt -l .
```

---

## License

MIT