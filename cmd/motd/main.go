package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/zyrexdz/mc-scanner/internal/mc"
)

var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() {
	for _, a := range os.Args[1:] {
		if a == "--version" || a == "-version" {
			fmt.Printf("motd %s (commit %s, built %s)\n", version, commit, buildDate)
			return
		}
	}
	opts, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "usage: %s [--timeout ms] [--json] <host[:port]>\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	opts.ping.MaxSample = 1000
	opts.ping.Protocol = mc.LatestProtocol()
	if opts.protocol > 0 {
		opts.ping.Protocol = opts.protocol
	}

	ctx, cancel := context.WithTimeout(context.Background(), opts.ping.Timeout*3)
	defer cancel()

	result, err := mc.Ping(ctx, opts.host, opts.port, opts.ping)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: all protocols failed: %v\n", err)
		os.Exit(1)
	}

	info := result.Info
	if opts.jsonOut {
		out, err := json.MarshalIndent(info, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(string(out))
		return
	}

	known := "unknown"
	if v, ok := mc.VersionForProtocol(info.Protocol); ok {
		known = v
	}
	fmt.Printf("Target:    %s:%d\n", opts.host, opts.port)
	fmt.Printf("Mode:      %s\n", result.Mode)
	fmt.Printf("Version:   %s\n", info.VersionName)
	fmt.Printf("Protocol:  %d (%s)\n", info.Protocol, known)
	fmt.Printf("Software:  %s\n", info.Software)
	fmt.Printf("Players:   %d/%d\n", info.OnlinePlayers, info.MaxPlayers)
	if info.PlayerCount > 0 {
		names := make([]string, 0, info.PlayerCount)
		for _, p := range info.Players {
			names = append(names, p.Name)
		}
		fmt.Printf("Sample:    %s\n", strings.Join(names, ", "))
	}
	fmt.Printf("MOTD:      %s\n", mc.MOTDToANSI(info.MOTD))
}

type cliOptions struct {
	host     string
	port     int
	timeout  time.Duration
	jsonOut  bool
	protocol int
	ping     mc.Options
}

func parseArgs(args []string) (cliOptions, error) {
	timeout := 3 * time.Second
	var jsonOut bool
	var protocol int
	var target string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--timeout", "-timeout":
			if i+1 >= len(args) {
				return cliOptions{}, fmt.Errorf("--timeout needs a value")
			}
			ms, err := strconv.Atoi(args[i+1])
			if err != nil || ms <= 0 {
				return cliOptions{}, fmt.Errorf("invalid timeout %q", args[i+1])
			}
			timeout = time.Duration(ms) * time.Millisecond
			i++
		case "--json", "-json":
			jsonOut = true
		case "--protocol", "-protocol":
			if i+1 >= len(args) {
				return cliOptions{}, fmt.Errorf("--protocol needs a value")
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 0 {
				return cliOptions{}, fmt.Errorf("invalid protocol %q", args[i+1])
			}
			protocol = n
			i++
		case "-h", "--help":
			return cliOptions{}, fmt.Errorf("-h / --help requested")
		default:
			if strings.HasPrefix(args[i], "-") {
				return cliOptions{}, fmt.Errorf("unknown flag %q", args[i])
			}
			if target != "" {
				return cliOptions{}, fmt.Errorf("unexpected extra argument %q", args[i])
			}
			target = args[i]
		}
	}
	if target == "" {
		return cliOptions{}, fmt.Errorf("missing target")
	}
	host, port, err := parseTarget(target)
	if err != nil {
		return cliOptions{}, err
	}
	return cliOptions{
		host:     host,
		port:     port,
		timeout:  timeout,
		jsonOut:  jsonOut,
		protocol: protocol,
		ping: mc.Options{
			Timeout:   timeout,
			MaxSample: 1000,
		},
	}, nil
}

func parseTarget(target string) (string, int, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", 0, fmt.Errorf("empty target")
	}
	if strings.HasPrefix(target, "[") {
		end := strings.Index(target, "]")
		if end < 0 {
			return "", 0, fmt.Errorf("invalid address %q", target)
		}
		host := target[1:end]
		port := 25565
		rest := target[end+1:]
		if strings.HasPrefix(rest, ":") {
			p, err := strconv.Atoi(rest[1:])
			if err != nil || p < 1 || p > 65535 {
				return "", 0, fmt.Errorf("invalid port %q", rest[1:])
			}
			port = p
		} else if rest != "" {
			return "", 0, fmt.Errorf("invalid address %q", target)
		}
		return host, port, nil
	}
	idx := strings.LastIndex(target, ":")
	if idx < 0 {
		return target, 25565, nil
	}
	host := target[:idx]
	if host == "" {
		return "", 0, fmt.Errorf("missing host in %q", target)
	}
	port, err := strconv.Atoi(target[idx+1:])
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", target[idx+1:])
	}
	return host, port, nil
}
