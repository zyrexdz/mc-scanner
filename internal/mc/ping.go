package mc

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"
)

type Options struct {
	Timeout   time.Duration
	Protocol  int
	Hostname  string
	MaxSample int
}

func DefaultOptions() Options {
	return Options{
		Timeout:   DefaultTimeoutMs * time.Millisecond,
		Protocol:  LatestProtocol(),
		MaxSample: 1000,
	}
}

type Result struct {
	Info   ServerInfo
	Legacy bool
	Mode   string
}

func pingConn(conn net.Conn, host string, port int, opts Options) (ServerInfo, string, error) {
	deadline := time.Now().Add(opts.Timeout)
	if err := conn.SetDeadline(deadline); err != nil {
		return ServerInfo{}, "modern", err
	}
	protocol := opts.Protocol
	if protocol == 0 {
		protocol = LatestProtocol()
	}
	handshakeHost := opts.Hostname
	if handshakeHost == "" {
		handshakeHost = host
	}
	request := BuildHandshake(Handshake{Protocol: protocol, Host: handshakeHost, Port: uint16(port), Next: StatusState})
	request = append(request, BuildStatusRequest()...)
	if _, err := conn.Write(request); err != nil {
		return ServerInfo{}, "modern", fmt.Errorf("write handshake: %w", err)
	}
	raw, err := ReadStatusResponse(conn)
	if err != nil {
		return ServerInfo{}, "modern", err
	}
	maxSample := opts.MaxSample
	if maxSample <= 0 {
		maxSample = 1000
	}
	info, err := ParseStatusJSON(raw, maxSample)
	if err != nil {
		return ServerInfo{}, "modern", err
	}
	return info, "modern", nil
}

func legacyConn(conn net.Conn, host string, port int, opts Options) (ServerInfo, error) {
	if err := conn.SetDeadline(time.Now().Add(opts.Timeout)); err != nil {
		return ServerInfo{}, err
	}
	protocol := opts.Protocol
	if protocol == 0 {
		protocol = LatestProtocol()
	}
	if protocol > 255 {
		protocol = 74
	}
	request := LegacyRequest16(host, uint16(port), byte(protocol))
	if len(request) == 0 {
		request = []byte{0xFE, 0x01}
	}
	if _, err := conn.Write(request); err != nil {
		return ServerInfo{}, fmt.Errorf("write legacy ping: %w", err)
	}
	raw, err := readKickPacket(conn)
	if err != nil {
		return ServerInfo{}, err
	}
	legacy, err := ParseLegacyResponse(raw)
	if err != nil {
		return ServerInfo{}, err
	}
	info := ServerInfo{
		VersionName:   legacy.Version,
		Protocol:      legacy.Protocol,
		MaxPlayers:    legacy.Max,
		OnlinePlayers: legacy.Online,
		MOTD:          legacy.MOTD,
	}
	info.ServerType = DetectServerType(info.VersionName, info.MOTD, "")
	info.Software = info.ServerType.String()
	return info, nil
}

func Ping(ctx context.Context, host string, port int, opts Options) (Result, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeoutMs * time.Millisecond
	}
	address := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: opts.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return Result{}, err
	}
	info, mode, modernErr := pingConn(conn, host, port, opts)
	_ = conn.Close()
	if modernErr == nil {
		return Result{Info: info, Mode: mode}, nil
	}

	conn2, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return Result{}, fmt.Errorf("modern ping: %v; legacy dial: %w", modernErr, err)
	}
	legacyInfo, legacyErr := legacyConn(conn2, host, port, opts)
	_ = conn2.Close()
	if legacyErr != nil {
		return Result{}, fmt.Errorf("modern ping: %v; legacy ping: %w", modernErr, legacyErr)
	}
	return Result{Info: legacyInfo, Legacy: true, Mode: "legacy"}, nil
}
