package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zyrexdz/mc-scanner/internal/mc"
)

const (
	defaultPort      = 25565
	defaultThreads   = 200
	maxThreads       = 20000
	defaultTimeoutMs = 1500
	minTimeoutMs     = 100
	maxTimeoutMs     = 60000
	jobQueueSize     = 1 << 16
)

var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

type ScanJob struct {
	IP   uint32
	Port int
}

type Options struct {
	Mode         string
	InputFile    string
	OutputFile   string
	Threads      int
	MinPlayers   int
	VersionRange mc.VersionRange
	ServerTypes  map[mc.ServerType]struct{}
	Keywords     []string
	PortStart    int
	PortEnd      int
	Timeout      time.Duration
	Protocol     int
	Hostname     string
	SendWebhook  bool
	WebhookURL   string
	LookupISP    bool
	NoProgress   bool
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Printf("error: %v", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	opts, err := parseArgs(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	return execute(opts)
}

func usage(w io.Writer) {
	fmt.Fprintf(w, "mc-scanner - Minecraft server scanner\n\n")
	fmt.Fprintf(w, "Usage:\n")
	fmt.Fprintf(w, "  mc-scanner cidr     [flags] <cidr_file>\n")
	fmt.Fprintf(w, "  mc-scanner masscan  [flags] <masscan_file>\n")
	fmt.Fprintf(w, "  mc-scanner pipe     [flags]            (reads masscan output from stdin)\n\n")
	fmt.Fprintf(w, "Flags:\n")
	fmt.Fprintf(w, "  -o string         output CSV file (default \"hits.csv\")\n")
	fmt.Fprintf(w, "  -t int            concurrent workers (1-%d, default %d)\n", maxThreads, defaultThreads)
	fmt.Fprintf(w, "  -p range          port range, e.g. 25565 or 25565-25575 (cidr mode, default 25565)\n")
	fmt.Fprintf(w, "  -min int          minimum online players (default 0)\n")
	fmt.Fprintf(w, "  -version range    version filter: all, 1.20.4, 1.20-1.21, latest (default all)\n")
	fmt.Fprintf(w, "  -software list    comma separated server types, or all (default all)\n")
	fmt.Fprintf(w, "  -keywords file    file with one MOTD keyword per line\n")
	fmt.Fprintf(w, "  -timeout ms       connection timeout in milliseconds (%d-%d, default %d)\n", minTimeoutMs, maxTimeoutMs, defaultTimeoutMs)
	fmt.Fprintf(w, "  -protocol int     handshake protocol number (default latest, %d)\n", mc.LatestProtocol())
	fmt.Fprintf(w, "  -hostname string  hostname sent in the handshake (default the target IP)\n")
	fmt.Fprintf(w, "  -isp              resolve hosting ISP via Team Cymru DNS (slower)\n")
	fmt.Fprintf(w, "  -webhook          send Discord webhooks (requires DISCORD_WEBHOOK_URL)\n")
	fmt.Fprintf(w, "  -no-progress      disable the progress line\n")
	fmt.Fprintf(w, "  -list-versions    print all supported Minecraft versions and exit\n\n")
	fmt.Fprintf(w, "Supported server types:\n  %s\n\n", strings.Join(mc.ValidServerTypeNames(), ", "))
	fmt.Fprintf(w, "Latest supported Minecraft version: %s (protocol %d)\n", mc.LatestVersion().Name, mc.LatestProtocol())
}

func parseArgs(args []string) (Options, error) {
	var opts Options
	if len(args) == 0 {
		usage(os.Stderr)
		return opts, errors.New("missing command")
	}

	mode := strings.ToLower(args[0])
	switch mode {
	case "cidr", "masscan", "pipe":
	case "-h", "--help", "help":
		usage(os.Stderr)
		return opts, flag.ErrHelp
	default:
		return opts, fmt.Errorf("unknown command %q (expected cidr, masscan or pipe)", mode)
	}

	fs := flag.NewFlagSet("mc-scanner "+mode, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	outputFile := fs.String("o", "hits.csv", "output CSV file")
	threads := fs.Int("t", defaultThreads, "concurrent workers")
	minPlayers := fs.Int("min", 0, "minimum online players")
	portRange := fs.String("p", strconv.Itoa(defaultPort), "port or port range")
	versionSpec := fs.String("version", "all", "version range filter")
	softwareSpec := fs.String("software", "all", "server type filter")
	keywordFile := fs.String("keywords", "", "keyword filter file")
	timeoutMs := fs.Int("timeout", defaultTimeoutMs, "timeout in milliseconds")
	protocol := fs.Int("protocol", mc.LatestProtocol(), "handshake protocol number")
	hostname := fs.String("hostname", "", "hostname sent in the handshake")
	sendWebhook := fs.Bool("webhook", false, "send Discord webhooks")
	lookupISP := fs.Bool("isp", false, "resolve hosting ISP")
	noProgress := fs.Bool("no-progress", false, "disable progress output")
	listVersions := fs.Bool("list-versions", false, "print supported Minecraft versions")
	showVersion := fs.Bool("version-info", false, "print build version and exit")

	flagArgs, positional, err := splitFlags(args[1:])
	if err != nil {
		return opts, err
	}
	if err := fs.Parse(flagArgs); err != nil {
		return opts, err
	}

	if *showVersion {
		fmt.Printf("mc-scanner %s (commit %s, built %s)\n", version, commit, buildDate)
		return opts, flag.ErrHelp
	}

	if *listVersions {
		for _, v := range mc.AllVersions() {
			fmt.Printf("%-8s %d\n", v.Name, v.Protocol)
		}
		return opts, flag.ErrHelp
	}

	if *threads < 1 || *threads > maxThreads {
		return opts, fmt.Errorf("threads must be between 1 and %d, got %d", maxThreads, *threads)
	}
	if *minPlayers < 0 {
		return opts, fmt.Errorf("min players cannot be negative: %d", *minPlayers)
	}
	if *timeoutMs < minTimeoutMs || *timeoutMs > maxTimeoutMs {
		return opts, fmt.Errorf("timeout must be between %d and %d ms, got %d", minTimeoutMs, maxTimeoutMs, *timeoutMs)
	}
	if *protocol < 0 || *protocol > 0x7FFFFFFF {
		return opts, fmt.Errorf("invalid protocol number: %d", *protocol)
	}

	portStart, portEnd, err := parsePortRange(*portRange)
	if err != nil {
		return opts, err
	}

	versionRange, err := mc.ParseVersionRange(*versionSpec)
	if err != nil {
		return opts, err
	}

	serverTypes, err := mc.ParseServerTypes(*softwareSpec)
	if err != nil {
		return opts, err
	}

	var keywords []string
	if *keywordFile != "" {
		keywords, err = loadKeywords(*keywordFile)
		if err != nil {
			return opts, err
		}
	}

	rest := positional
	switch mode {
	case "cidr", "masscan":
		if len(rest) != 1 {
			usage(os.Stderr)
			return opts, fmt.Errorf("%s mode requires exactly one input file", mode)
		}
	case "pipe":
		if len(rest) != 0 {
			usage(os.Stderr)
			return opts, errors.New("pipe mode does not take positional arguments")
		}
	}

	opts = Options{
		Mode:         mode,
		OutputFile:   *outputFile,
		Threads:      *threads,
		MinPlayers:   *minPlayers,
		VersionRange: versionRange,
		ServerTypes:  serverTypes,
		Keywords:     keywords,
		PortStart:    portStart,
		PortEnd:      portEnd,
		Timeout:      time.Duration(*timeoutMs) * time.Millisecond,
		Protocol:     *protocol,
		Hostname:     *hostname,
		SendWebhook:  *sendWebhook,
		WebhookURL:   os.Getenv("DISCORD_WEBHOOK_URL"),
		LookupISP:    *lookupISP,
		NoProgress:   *noProgress,
	}
	if len(rest) == 1 {
		opts.InputFile = rest[0]
	}
	if opts.SendWebhook && opts.WebhookURL == "" {
		return opts, errors.New("-webhook requires the DISCORD_WEBHOOK_URL environment variable")
	}
	return opts, nil
}

func splitFlags(args []string) ([]string, []string, error) {
	intFlags := map[string]bool{
		"t": true, "min": true, "timeout": true, "protocol": true,
	}
	boolFlags := map[string]bool{
		"webhook": true, "no-progress": true, "list-versions": true, "isp": true, "version-info": true,
	}
	valueFlags := map[string]bool{
		"o": true, "p": true, "version": true, "software": true, "keywords": true, "hostname": true,
	}
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional = append(positional, arg)
			continue
		}
		if strings.Contains(arg, "=") {
			flags = append(flags, arg)
			continue
		}
		name := strings.TrimLeft(arg, "-")
		if boolFlags[name] {
			flags = append(flags, arg)
			continue
		}
		if valueFlags[name] || intFlags[name] {
			if i+1 >= len(args) {
				return nil, nil, fmt.Errorf("flag %s needs a value", arg)
			}
			flags = append(flags, arg, args[i+1])
			i++
			continue
		}
		if arg == "-h" || arg == "--help" {
			flags = append(flags, arg)
			continue
		}
		return nil, nil, fmt.Errorf("unknown flag %q", arg)
	}
	return flags, positional, nil
}

func parsePortRange(spec string) (int, int, error) {
	spec = strings.TrimSpace(spec)
	if strings.Contains(spec, "-") {
		parts := strings.Split(spec, "-")
		if len(parts) != 2 {
			return 0, 0, fmt.Errorf("invalid port range %q", spec)
		}
		start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil {
			return 0, 0, fmt.Errorf("invalid port range %q", spec)
		}
		if start < 1 || end > 65535 || start > end {
			return 0, 0, fmt.Errorf("port range must be within 1-65535 and start <= end, got %q", spec)
		}
		return start, end, nil
	}
	port, err := strconv.Atoi(spec)
	if err != nil || port < 1 || port > 65535 {
		return 0, 0, fmt.Errorf("invalid port %q", spec)
	}
	return port, port, nil
}

func loadKeywords(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open keywords file: %w", err)
	}
	defer f.Close()
	var kws []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kws = append(kws, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read keywords file: %w", err)
	}
	return kws, nil
}

func execute(opts Options) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return executeWithContext(ctx, opts)
}

func executeWithContext(ctx context.Context, opts Options) error {

	var ranges []mc.IPRange
	if opts.Mode == "cidr" {
		var err error
		ranges, err = loadCIDRFile(opts.InputFile)
		if err != nil {
			return err
		}
		if len(ranges) == 0 {
			return errors.New("no valid CIDR ranges in input file")
		}
	}

	outputFile, err := os.Create(opts.OutputFile)
	if err != nil {
		return fmt.Errorf("create output file: %w", err)
	}
	defer outputFile.Close()

	s, err := newScanner(opts, csv.NewWriter(outputFile))
	if err != nil {
		return err
	}
	defer s.close()

	if opts.Mode == "cidr" {
		s.totalExpected.Store(totalJobCount(ranges, opts.PortStart, opts.PortEnd))
	}

	var progressDone chan struct{}
	if !opts.NoProgress {
		progressDone = make(chan struct{})
		go s.progressLoop(progressDone)
	}

	for i := 0; i < opts.Threads; i++ {
		s.wg.Add(1)
		go s.worker(ctx)
	}

	var produceErr error
	switch opts.Mode {
	case "cidr":
		produceErr = s.produceCIDR(ctx, ranges)
	case "masscan":
		produceErr = s.produceMasscanFile(ctx, opts.InputFile)
	case "pipe":
		produceErr = s.produceMasscanStream(ctx, os.Stdin)
	}

	close(s.jobs)
	s.wg.Wait()
	interrupted := ctx.Err() != nil
	if progressDone != nil {
		close(progressDone)
		<-progressDone
	}
	if err := s.flushOutput(); err != nil {
		return err
	}
	if s.webhooks != nil {
		s.webhooks.Close()
	}
	if produceErr != nil && !errors.Is(produceErr, context.Canceled) {
		return produceErr
	}
	if interrupted {
		fmt.Printf("\n\033[33mInterrupted. Partial results written to %s\033[0m\n", opts.OutputFile)
		return nil
	}
	fmt.Printf("\n\033[32mScan complete. Total found: %d\033[0m\n", s.totalFound.Load())
	return nil
}

func loadCIDRFile(path string) ([]mc.IPRange, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open CIDR file: %w", err)
	}
	defer f.Close()
	var ranges []mc.IPRange
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var invalid int
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r, err := mc.ParseCIDR(line)
		if err != nil {
			invalid++
			log.Printf("skipping invalid CIDR %q: %v", line, err)
			continue
		}
		ranges = append(ranges, r)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read CIDR file: %w", err)
	}
	if invalid > 0 {
		log.Printf("%d invalid CIDR entries skipped", invalid)
	}
	return ranges, nil
}

func totalJobCount(ranges []mc.IPRange, portStart, portEnd int) int64 {
	var total int64
	ports := int64(portEnd - portStart + 1)
	for _, r := range ranges {
		total += int64(r.Count()) * ports
	}
	return total
}

type scannerState struct {
	opts          Options
	filter        mc.ServerFilter
	jobs          chan ScanJob
	wg            sync.WaitGroup
	totalScanned  atomic.Int64
	totalFound    atomic.Int64
	totalExpected atomic.Int64
	started       time.Time
	outFile       *csv.Writer
	outMu         sync.Mutex
	printMu       sync.Mutex
	webhooks      *WebhookSender
}

func newScanner(opts Options, outputFile *csv.Writer) (*scannerState, error) {
	s := &scannerState{
		opts:    opts,
		filter:  mc.NewServerFilter(opts.ServerTypes, opts.Keywords, opts.VersionRange),
		jobs:    make(chan ScanJob, jobQueueSize),
		started: time.Now(),
		outFile: outputFile,
	}
	if err := s.outFile.Write([]string{
		"address", "version", "protocol", "online", "max", "players", "motd", "software", "isp",
	}); err != nil {
		return nil, fmt.Errorf("write csv header: %w", err)
	}
	if opts.SendWebhook {
		s.webhooks = NewWebhookSender(opts.WebhookURL, 2)
	}
	return s, nil
}

func (s *scannerState) close() {
	if s.webhooks != nil {
		s.webhooks.Close()
	}
}

func (s *scannerState) flushOutput() error {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	s.outFile.Flush()
	if err := s.outFile.Error(); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

func (s *scannerState) worker(ctx context.Context) {
	defer s.wg.Done()
	pingOpts := mc.Options{
		Timeout:   s.opts.Timeout,
		Protocol:  s.opts.Protocol,
		Hostname:  s.opts.Hostname,
		MaxSample: 1000,
	}
	for {
		select {
		case <-ctx.Done():
			return
		case job, ok := <-s.jobs:
			if !ok {
				return
			}
			s.scanOne(ctx, job, pingOpts)
		}
	}
}

func (s *scannerState) scanOne(ctx context.Context, job ScanJob, pingOpts mc.Options) {
	s.totalScanned.Add(1)
	ipStr := mc.IPToString(job.IP)
	result, err := mc.Ping(ctx, ipStr, job.Port, pingOpts)
	if err != nil {
		return
	}
	info := result.Info
	if info.OnlinePlayers < s.opts.MinPlayers {
		return
	}
	if !s.filter.Matches(info) {
		return
	}
	if s.opts.LookupISP {
		info.ISP = mc.LookupISP(ipStr)
	} else {
		info.ISP = "Unknown"
	}
	s.totalFound.Add(1)
	s.printHit(ipStr, job.Port, info)
	if err := s.writeHit(ipStr, job.Port, info); err != nil {
		s.logError("write hit: %v", err)
	}
	if s.webhooks != nil {
		s.webhooks.Enqueue(webhookPayload(info, ipStr, job.Port))
	}
}

func (s *scannerState) printHit(ip string, port int, info mc.ServerInfo) {
	playerList := "None"
	if info.PlayerCount > 0 {
		names := make([]string, 0, info.PlayerCount)
		for _, p := range info.Players {
			names = append(names, p.Name)
		}
		playerList = strings.Join(names, ", ")
	}
	s.printMu.Lock()
	defer s.printMu.Unlock()
	fmt.Print("\r\033[K")
	fmt.Printf(
		"\n\033[1;34m%s\033[0m\n"+
			"\033[1;36m%s:%d\033[0m\n"+
			" ISP:      %s\n"+
			" Version:  %s (%d)\n"+
			" Software: %s\n"+
			" Players:  %d/%d\n"+
			" Names:    %s\n"+
			" MOTD:     %s\n",
		strings.Repeat("─", 52),
		ip, port,
		info.ISP,
		mc.MOTDToANSI(info.VersionName), info.Protocol,
		info.Software,
		info.OnlinePlayers, info.MaxPlayers,
		mc.MOTDToANSI(playerList),
		mc.MOTDToANSI(info.MOTD),
	)
}

func (s *scannerState) writeHit(ip string, port int, info mc.ServerInfo) error {
	players := make([]string, 0, info.PlayerCount)
	for _, p := range info.Players {
		players = append(players, p.Name)
	}
	record := []string{
		fmt.Sprintf("%s:%d", ip, port),
		info.VersionName,
		fmt.Sprintf("%d", info.Protocol),
		fmt.Sprintf("%d", info.OnlinePlayers),
		fmt.Sprintf("%d", info.MaxPlayers),
		strings.Join(players, ";"),
		info.MOTD,
		info.Software,
		info.ISP,
	}
	s.outMu.Lock()
	defer s.outMu.Unlock()
	if err := s.outFile.Write(record); err != nil {
		return err
	}
	return s.outFile.Error()
}

func (s *scannerState) logError(format string, args ...any) {
	s.printMu.Lock()
	defer s.printMu.Unlock()
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}

func (s *scannerState) progressLoop(done <-chan struct{}) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			s.renderProgress()
		}
	}
}

func (s *scannerState) renderProgress() {
	scanned := s.totalScanned.Load()
	found := s.totalFound.Load()
	elapsed := time.Since(s.started).Seconds()
	if elapsed < 0.05 {
		return
	}
	rate := float64(scanned) / elapsed
	s.printMu.Lock()
	defer s.printMu.Unlock()
	expected := s.totalExpected.Load()
	if expected > 0 {
		remaining := expected - scanned
		if remaining < 0 {
			remaining = 0
		}
		eta := "00:00:00"
		if rate > 0 {
			secs := int(float64(remaining) / rate)
			eta = fmt.Sprintf("%02d:%02d:%02d", secs/3600, (secs%3600)/60, secs%60)
		}
		fmt.Printf("\r\033[KAttempts: %d | Found: %d | Attempts/s: %.0f | ETA: %s | %d/%d",
			scanned, found, rate, eta, scanned, expected)
		return
	}
	fmt.Printf("\r\033[KAttempts: %d | Found: %d | Attempts/s: %.0f", scanned, found, rate)
}

type WebhookSender struct {
	url    string
	client *http.Client
	ch     chan []byte
	wg     sync.WaitGroup
	once   sync.Once
}

func NewWebhookSender(url string, workers int) *WebhookSender {
	if workers < 1 {
		workers = 1
	}
	w := &WebhookSender{
		url:    url,
		client: &http.Client{Timeout: 10 * time.Second},
		ch:     make(chan []byte, 256),
	}
	for i := 0; i < workers; i++ {
		w.wg.Add(1)
		go w.worker()
	}
	return w
}

func (w *WebhookSender) Enqueue(payload []byte) {
	select {
	case w.ch <- payload:
	default:
	}
}

func (w *WebhookSender) Close() {
	w.once.Do(func() {
		close(w.ch)
		w.wg.Wait()
	})
}

func (w *WebhookSender) worker() {
	defer w.wg.Done()
	for payload := range w.ch {
		w.send(payload)
	}
}

func (w *WebhookSender) send(payload []byte) {
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequest(http.MethodPost, w.url, strings.NewReader(string(payload)))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := w.client.Do(req)
		if err != nil {
			time.Sleep(time.Duration(attempt+1) * time.Second)
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			wait := time.Duration(1+attempt) * time.Second
			if resp.Header.Get("Retry-After") != "" {
				if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
					wait = time.Duration(secs) * time.Second
				}
			}
			time.Sleep(wait)
			continue
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return
		}
		_ = body
		return
	}
}

func webhookPayload(info mc.ServerInfo, ip string, port int) []byte {
	embed := map[string]any{
		"title": "New Minecraft Server Discovered",
		"color": 5763719,
		"fields": []map[string]any{
			{"name": "IP:Port", "value": fmt.Sprintf("`%s:%d`", ip, port), "inline": true},
			{"name": "ISP", "value": fmt.Sprintf("`%s`", info.ISP), "inline": true},
			{"name": "Software", "value": fmt.Sprintf("`%s`", info.Software), "inline": true},
			{"name": "Version", "value": fmt.Sprintf("`%s`", info.VersionName), "inline": true},
			{"name": "Protocol", "value": fmt.Sprintf("`%d`", info.Protocol), "inline": true},
			{"name": "Players", "value": fmt.Sprintf("`%d/%d`", info.OnlinePlayers, info.MaxPlayers), "inline": true},
			{"name": "MOTD", "value": fmt.Sprintf("`%s`", info.MOTD)},
		},
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	}
	payload := map[string]any{"embeds": []any{embed}}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil
	}
	return body
}

func (s *scannerState) produceCIDR(ctx context.Context, ranges []mc.IPRange) error {
	for _, r := range ranges {
		for ip := uint64(r.Start); ip <= uint64(r.End); ip++ {
			for port := s.opts.PortStart; port <= s.opts.PortEnd; port++ {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case s.jobs <- ScanJob{IP: uint32(ip), Port: port}:
				}
			}
		}
	}
	return nil
}

func (s *scannerState) produceMasscanFile(ctx context.Context, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open masscan file: %w", err)
	}
	defer f.Close()
	return s.produceMasscanStream(ctx, f)
}

type dedupeSet struct {
	shards [64]struct {
		mu sync.Mutex
		m  map[uint64]struct{}
	}
}

func newDedupeSet() *dedupeSet {
	d := &dedupeSet{}
	for i := range d.shards {
		d.shards[i].m = make(map[uint64]struct{})
	}
	return d
}

func (d *dedupeSet) add(key uint64) bool {
	shard := &d.shards[key&63]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	if _, ok := shard.m[key]; ok {
		return false
	}
	shard.m[key] = struct{}{}
	return true
}

func (s *scannerState) produceMasscanStream(ctx context.Context, r io.Reader) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	seen := newDedupeSet()
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ip, port, ok := parseMasscanLine(line)
		if !ok {
			continue
		}
		if !seen.add(mc.MakeJobKey(ip, port)) {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case s.jobs <- ScanJob{IP: ip, Port: port}:
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read masscan stream: %w", err)
	}
	return nil
}

func parseMasscanLine(line string) (uint32, int, bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return 0, 0, false
	}
	switch fields[0] {
	case "open":
		if len(fields) >= 4 && fields[1] == "tcp" {
			port, err := strconv.Atoi(fields[2])
			if err != nil || port < 1 || port > 65535 {
				return 0, 0, false
			}
			ip, err := mc.ParseIP(fields[3])
			if err != nil {
				return 0, 0, false
			}
			return ip, port, true
		}
	case "Discovered":
		if len(fields) >= 6 && fields[1] == "open" && fields[2] == "port" {
			portField := strings.SplitN(fields[3], "/", 2)[0]
			port, err := strconv.Atoi(portField)
			if err != nil || port < 1 || port > 65535 {
				return 0, 0, false
			}
			if fields[4] != "on" {
				return 0, 0, false
			}
			ip, err := mc.ParseIP(fields[5])
			if err != nil {
				return 0, 0, false
			}
			return ip, port, true
		}
	}
	return 0, 0, false
}
