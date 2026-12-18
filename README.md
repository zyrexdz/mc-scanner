<div align="center">

# mc-scanner

A Minecraft server scanner written in Go.

Give it a list of IPs (CIDRs, a masscan file, or a live masscan pipe) and it pings every server on port 25565, reads the MOTD and player counts, figures out what software is running, and writes the results to a CSV file.

[![Go](https://img.shields.io/badge/Go-1.21+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Release](https://img.shields.io/github/v/release/zyrexdz/mc-scanner?color=brightgreen)](https://github.com/zyrexdz/mc-scanner/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/zyrexdz/mc-scanner/ci.yml)](https://github.com/zyrexdz/mc-scanner/actions)

<img src="assets/terminal.png" alt="mc-scanner output while scanning Hetzner IP ranges" width="820"/>

</div>

---

## What it does

Normal port scanners like masscan or ZMap can tell you a port is open, but they don't know anything about Minecraft. This tool speaks the Minecraft protocol, so for each open port it can tell you:

- the version and protocol number
- the MOTD, with colours
- how many players are online, and who they are
- what server software it runs (Paper, Spigot, Velocity, Forge, Fabric, Purpur, Vanilla and more)

It supports every Java version from 1.0 to 26.4.1 (protocol 779), and it falls back to the old legacy ping for pre-1.7 servers.

## Install

Grab a prebuilt binary from [Releases](https://github.com/zyrexdz/mc-scanner/releases). Each archive contains both `mc-scanner` and `motd`.

| Platform | Download |
| --- | --- |
| Linux x86_64 | `mc-scanner_<version>_linux_amd64.tar.gz` |
| Linux arm64 | `mc-scanner_<version>_linux_arm64.tar.gz` |
| Windows x86_64 | `mc-scanner_<version>_windows_amd64.zip` |
| Windows arm64 | `mc-scanner_<version>_windows_arm64.zip` |
| macOS x86_64 | `mc-scanner_<version>_darwin_amd64.tar.gz` |
| macOS arm64 | `mc-scanner_<version>_darwin_arm64.tar.gz` |

Or build it yourself:

```bash
git clone https://github.com/zyrexdz/mc-scanner.git
cd mc-scanner
./build.sh
```

`build.sh` handles everything for you: it runs the checks, builds a binary for your machine, and creates release archives for every platform. It works on Debian, Ubuntu, other Linux distros, macOS, and Windows (run it from Git Bash). If Go isn't installed, the script downloads a checksum-verified copy into `~/.local/go` and keeps going.

There are a few other commands if you want them:

```bash
./build.sh host     # just build for this machine
./build.sh dist     # cross-compile all platforms into dist/
./build.sh check    # gofmt, go vet, tests, build
./build.sh clean    # remove build/ and dist/
```

## Run it

There are three modes.

**Scan a CIDR list.** Put one range per line in a file:

```bash
echo "116.202.0.0/16" > my_cidrs.txt
./mc-scanner cidr -p 25565 -t 20000 -o hits.csv my_cidrs.txt
```

**Pipe masscan straight in.** No temp file needed:

```bash
masscan 0.0.0.0/0 -p 25565 --rate 1000000 --retries 2 -oL - 2>/dev/null \
  | ./mc-scanner pipe -t 20000 -o hits.csv
```

**Or read a saved masscan file:**

```bash
./mc-scanner masscan -t 20000 -o hits.csv masscan-output.txt
```

### Filtering

You can narrow down what gets written to the CSV:

```bash
# only Paper or Spigot servers on 1.20 - 1.21 with at least 5 players
./mc-scanner cidr -version 1.20-1.21 -software paper,spigot -min 5 -t 20000 -o hits.csv my_cidrs.txt

# only servers on the latest version
./mc-scanner cidr -version latest -o hits.csv my_cidrs.txt

# only MOTDs that contain one of your keywords
./mc-scanner cidr -keywords keywords.txt -o hits.csv my_cidrs.txt
```

### Check one server

The `motd` tool is a small inspector for a single server:

```bash
./motd play.hypixel.net
./motd --json play.hypixel.net:25565
./motd --timeout 5000 1.2.3.4:25565
```

<img src="assets/motd.png" alt="motd tool output" width="680"/>

## Flags

| Flag | Default | What it does |
| --- | --- | --- |
| `-o file` | `hits.csv` | where to write results |
| `-t n` | `200` | how many connections to run at once (1 - 20000) |
| `-p range` | `25565` | port or port range, like `25565` or `25565-25575` (cidr mode) |
| `-min n` | `0` | minimum players online |
| `-version range` | `all` | `all`, `1.20.4`, `1.20-1.21`, `1.20-`, `-1.12.2`, or `latest` |
| `-software list` | `all` | server types, comma separated, or `all` |
| `-keywords file` | none | one keyword per line; case doesn't matter, `#` starts a comment |
| `-timeout ms` | `1500` | connection timeout (100 - 60000) |
| `-protocol n` | latest | protocol number sent in the handshake (default 779) |
| `-hostname name` | target IP | hostname sent in the handshake |
| `-isp` | off | look up the host's ISP (slower, uses DNS) |
| `-webhook` | off | send Discord alerts (needs `DISCORD_WEBHOOK_URL`) |
| `-no-progress` | off | hide the progress line |
| `-list-versions` | - | print all supported versions and quit |

Flags can go before or after the input file, whichever you prefer.

Server types: `java`, `vanilla`, `paper`, `spigot`, `bukkit`, `purpur`, `folia`, `pufferfish`, `velocity`, `leaves`, `waterfall`, `bungeecord`, `thermos`, `neoforge`, `lexforge`, `forge`, `fabric`, `quilt`.

## Output

The CSV has a header row and then one row per server found:

```csv
address,version,protocol,online,max,players,motd,software,isp
116.202.4.27:25565,Mindestens 26.3,777,133,134,,"MINEVALE.DE CityBuild (26.3)",LexForge,Unknown
116.202.9.142:25565,1.7.10,5,326,800,"Serjic1337, olen1337, uliata2011",LavaCraft,Vanilla,Unknown
```

MOTDs and player names are wrapped in quotes, so commas, quotes and newlines in them won't break the file.

## How fast is it

I measured this on a cheap 1 CPU VPS against Hetzner IP ranges (3.2 million addresses):

| Workers | Timeout | Attempts per second | CPU |
| --- | --- | --- | --- |
| 1,000 | 1500 ms | 667 | ~5% |
| 5,000 | 1500 ms | 3,573 | ~25% |
| 15,000 | 1500 ms | 10,135 | ~70% |
| 20,000 | 1500 ms | 12,274 | 95% |
| 20,000 | 500 ms | 14,175 | 95% |

A 5 minute scan found 4,414 servers (Vanilla 2154, Paper 1161, Velocity 468, LexForge 406, Purpur 90, Spigot 81) out of 3.72 million attempts.

A few things I learned from running it:

- More workers helps until the CPU is maxed out, then it stops helping.
- One CPU core does about 12 - 13k attempts per second. More cores scale roughly linearly.
- If you go above 1000 workers, raise `ulimit -n` first or you'll run out of file descriptors.
- A lower `-timeout` is a bit faster, but it misses slow servers. 1500 ms is a good default.

## Discord alerts

Send every hit to a Discord webhook:

```bash
export DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/..."
./mc-scanner pipe -webhook -t 20000 -o hits.csv
```

The sender has a small queue, retries on rate limits, and doesn't block the scan.

## How it works

1. Read targets from a CIDR file, a masscan file, or stdin.
2. Open a TCP connection with a worker pool and a timeout.
3. Send the modern status request. If that fails, try the 1.6 legacy ping, then the even older pre-1.4 format.
4. Pull out the version, protocol, MOTD (JSON components and colours), player list and software.
5. Apply your filters: players, version range, software, keywords.
6. Print the hit in colour and write it to the CSV.

## Tests

```bash
go test ./...        # 55 tests, including fake modern and legacy servers
go test -race ./...
go vet ./...
gofmt -l .
```

## License

MIT
