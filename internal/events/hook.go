package events

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/orangeboyChen/appstore-connect-mcp/internal/callbackorigin"
)

type Hook struct {
	client  *http.Client
	origins callbackorigin.List
}

var (
	errCallbackOrigin  = errors.New("callback origin not permitted")
	errCallbackAddress = errors.New("callback address rejected")
)

var dns = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func NewHook(cidrs, callbackOrigins string) (*Hook, error) {
	invalid := errors.New("invalid callback policy")
	origins, err := callbackorigin.Parse(callbackOrigins)
	if err != nil {
		return nil, err
	}

	var extra []netip.Prefix
	pool := netip.MustParsePrefix("198.18.0.0/15")
	if cidrs != "" {
		for _, s := range strings.Split(cidrs, ",") {
			p, e := netip.ParsePrefix(s)
			if e != nil || p != p.Masked() || p.Bits() < 15 || !pool.Contains(p.Addr()) {
				return nil, invalid
			}
			extra = append(extra, p)
		}
	}
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil || !validHost(strings.ToLower(host)) || (len(origins) == 0 && port != "443") || (len(origins) != 0 && !origins.MatchesAddress(address)) {
			return nil, errCallbackOrigin
		}
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if e != nil {
			return nil, e
		}
		return dialAllowed(ctx, ips, extra, address, origins, new(net.Dialer).DialContext)
	}}
	return &Hook{origins: origins, client: &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Pin each TCP attempt to a validated address while preserving the hostname for TLS.
func dialAllowed(ctx context.Context, ips []netip.Addr, extra []netip.Prefix, address string, origins callbackorigin.List, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	_, port, err := net.SplitHostPort(address)
	if err != nil || (len(origins) != 0 && !origins.MatchesAddress(address)) {
		return nil, errCallbackOrigin
	}
	last := errCallbackAddress
	for _, ip := range ips {
		if !permitted(ip.Unmap(), extra) && !origins.AllowsLAN(address, ip) {
			continue
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		conn, err := dial(attempt, "tcp", net.JoinHostPort(ip.String(), port))
		cancel()
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

func permitted(ip netip.Addr, extra []netip.Prefix) bool {
	for _, p := range extra {
		if p.Contains(ip) {
			return true
		}
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && ip.As16()[0]>>5 != 1 {
		return false
	}
	for _, block := range strings.Fields("100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.31.196.0/24 192.52.193.0/24 192.88.99.0/24 192.175.48.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4 2001::/23 2001:db8::/32 2002::/16 2620:4f:8000::/48 3fff::/20") {
		if netip.MustParsePrefix(block).Contains(ip) {
			return false
		}
	}
	return true
}

func validHost(host string) bool { return len(host) <= 253 && dns.MatchString(host) }

func (h *Hook) Allowed(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path == "" || len(raw) > 2048 || strings.ContainsAny(raw, "#\\") {
		return false
	}
	if len(h.origins) != 0 {
		return h.origins.Matches(u)
	}
	return validHost(u.Host)
}

func (h *Hook) Post(ctx context.Context, s Subscription, id string, body []byte) int {
	if !h.Allowed(s.URL) {
		if body == nil {
			slog.Warn("callback verification failed", "reason", "origin_policy")
		}
		return 0
	}
	challenge := ""
	if body == nil {
		challenge = rand.Text()
		body, _ = json.Marshal(map[string]string{"type": "verification", "challenge": challenge})
	}
	req, err := http.NewRequestWithContext(ctx, "POST", s.URL, bytes.NewReader(body))
	if err != nil {
		return 0
	}
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	sign := func(secret []byte) string {
		m := hmac.New(sha256.New, secret)
		_, _ = io.WriteString(m, id+"."+stamp+".")
		_, _ = m.Write(body)
		return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
	}
	sig := sign(s.Secret)
	if challenge == "" && time.Now().Before(s.Until) {
		sig += " " + sign(s.Previous)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Webhook-Id", id)
	req.Header.Set("Webhook-Timestamp", stamp)
	req.Header.Set("Webhook-Signature", sig)
	req.Header.Set("X-MCP-Subscription-Id", s.ID)
	resp, e := h.client.Do(req)
	if e != nil {
		if challenge != "" {
			slog.Warn("callback verification failed", "reason", callbackFailureReason(e))
		}
		return 0
	}
	defer func() { _ = resp.Body.Close() }()
	if challenge != "" {
		if resp.StatusCode/100 != 2 {
			slog.Warn("callback verification failed", "reason", "http_error", "http_status", resp.StatusCode)
		}
		var ack struct{ Challenge string }
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4097))
		if len(raw) > 4096 || json.Unmarshal(raw, &ack) != nil || ack.Challenge != challenge {
			return 0
		}
	}
	return resp.StatusCode
}

func callbackFailureReason(err error) string {
	var cert *tls.CertificateVerificationError
	var dnsErr *net.DNSError
	switch {
	case errors.Is(err, errCallbackOrigin):
		return "origin_policy"
	case errors.Is(err, errCallbackAddress):
		return "address_rejected"
	case errors.As(err, &cert):
		return "tls_error"
	case errors.As(err, &dnsErr):
		return "dns_error"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "connection_error"
	}
}
