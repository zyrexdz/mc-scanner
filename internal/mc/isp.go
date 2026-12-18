package mc

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

type ISPLookup struct {
	cache sync.Map
	ttl   time.Duration
}

type ispEntry struct {
	value   string
	expires time.Time
}

func NewISPLookup(ttl time.Duration) *ISPLookup {
	return &ISPLookup{ttl: ttl}
}

var defaultISP = NewISPLookup(24 * time.Hour)

func LookupISP(ip string) string {
	return defaultISP.Lookup(context.Background(), ip)
}

func (l *ISPLookup) Lookup(ctx context.Context, ip string) string {
	if cached, ok := l.cache.Load(ip); ok {
		entry := cached.(ispEntry)
		if time.Now().Before(entry.expires) {
			return entry.value
		}
	}
	value := lookupISPUncached(ctx, ip)
	l.cache.Store(ip, ispEntry{value: value, expires: time.Now().Add(l.ttl)})
	return value
}

func lookupISPUncached(ctx context.Context, ip string) string {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return "Unknown"
	}
	rev := parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0] + ".origin.asn.cymru.com"
	txts, err := net.DefaultResolver.LookupTXT(ctx, rev)
	if err != nil || len(txts) == 0 {
		return "Unknown"
	}
	fields := strings.Split(txts[0], "|")
	asn := strings.TrimSpace(strings.Fields(fields[0])[0])
	if asn == "" {
		return "Unknown"
	}
	asnTXT, err := net.DefaultResolver.LookupTXT(ctx, "AS"+asn+".asn.cymru.com")
	if err != nil || len(asnTXT) == 0 {
		return "AS" + asn
	}
	asnFields := strings.Split(asnTXT[0], "|")
	if len(asnFields) < 5 {
		return "AS" + asn
	}
	isp := strings.TrimSpace(asnFields[4])
	if isp == "" {
		return "AS" + asn
	}
	return isp
}
