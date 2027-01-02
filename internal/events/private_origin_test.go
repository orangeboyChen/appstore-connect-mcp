package events

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/appstore-connect-mcp/internal/callbackorigin"
)

func TestTrustedLANCallbackDial(t *testing.T) {
	g := NewWithT(t)
	origins, err := callbackorigin.Parse("https://agent.example:54443")
	g.Expect(err).NotTo(HaveOccurred())
	var targets []string
	dial := func(_ context.Context, _, addr string) (net.Conn, error) {
		targets = append(targets, addr)
		return nil, nil
	}
	for _, raw := range []string{"10.23.45.67", "172.16.5.4", "192.168.5.4", "fd00::42"} {
		answers := []netip.Addr{netip.MustParseAddr(raw)}
		targets = nil
		_, err = dialAllowed(t.Context(), answers, nil, "agent.example:54443", origins, dial)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(targets).To(Equal([]string{net.JoinHostPort(raw, "54443")}))
		targets = nil
		_, err = dialAllowed(t.Context(), answers, nil, "agent.example:443", nil, dial)
		g.Expect(err).To(MatchError(errCallbackAddress))
		g.Expect(targets).To(BeEmpty())
	}
	for _, raw := range []string{"127.0.0.1", "::1", "169.254.169.254", "100.100.100.200", "fe80::1", "192.0.2.1", "::ffff:127.0.0.1"} {
		_, err = dialAllowed(t.Context(), []netip.Addr{netip.MustParseAddr(raw)}, nil, "agent.example:54443", origins, dial)
		g.Expect(err).To(MatchError(errCallbackAddress))
		g.Expect(targets).To(BeEmpty())
	}
	for _, address := range []string{"other.example:54443", "agent.example:443"} {
		_, err = dialAllowed(t.Context(), []netip.Addr{netip.MustParseAddr("10.23.45.67")}, nil, address, origins, dial)
		g.Expect(err).To(MatchError(errCallbackOrigin))
		g.Expect(targets).To(BeEmpty())
	}
}

func TestTrustedLANSignedChallenge(t *testing.T) {
	g := NewWithT(t)

	secret := []byte("synthetic-private-receiver-secret")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, secret)
		_, _ = io.WriteString(mac, r.Header.Get("Webhook-Id")+"."+r.Header.Get("Webhook-Timestamp")+".")
		_, _ = mac.Write(raw)
		if r.TLS.ServerName != "example.com" || r.Header.Get("Webhook-Signature") != "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body struct{ Challenge string }
		_ = json.Unmarshal(raw, &body)
		_ = json.NewEncoder(w).Encode(map[string]string{"challenge": body.Challenge})
	}))
	defer srv.Close()
	origins, err := callbackorigin.Parse("https://example.com:54443")
	g.Expect(err).NotTo(HaveOccurred())
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.23.45.67")}, nil
	}
	connect := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "10.23.45.67:54443" {
			t.Errorf("unexpected dial target %s", address)
		}
		return new(net.Dialer).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	h, err := NewHook("", "https://example.com:54443")
	g.Expect(err).NotTo(HaveOccurred())
	transport := h.client.Transport.(*http.Transport)
	transport.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		ips, err := lookup(ctx, "ip", "example.com")
		if err != nil {
			return nil, err
		}
		return dialAllowed(ctx, ips, nil, address, origins, connect)
	}
	g.Expect(h.Post(t.Context(), Subscription{ID: "synthetic-sub", Endpoint: Endpoint{URL: "https://example.com:54443/inbound", Secret: secret}}, "message", nil)).To(Equal(200))
}
