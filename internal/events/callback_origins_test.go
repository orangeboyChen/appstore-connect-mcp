package events

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"testing"

	. "github.com/onsi/gomega"
)

func TestConfiguredCallbackOrigins(t *testing.T) {
	g := NewWithT(t)
	h, err := NewHook("", "https://receiver.example,https://agent.example:54443")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(h.Allowed("https://receiver.example/inbound")).To(BeTrue())
	g.Expect(h.Allowed("https://agent.example:54443/inbound")).To(BeTrue())
	g.Expect(h.Allowed("https://agent.example/inbound")).To(BeFalse())
	g.Expect(h.Allowed("https://other.example:54443/inbound")).To(BeFalse())
	_, err = h.client.Transport.(*http.Transport).DialContext(t.Context(), "tcp", "agent.example:443")
	g.Expect(err).To(HaveOccurred())
	_, err = NewHook("", "not-an-origin")
	g.Expect(err).To(MatchError(ContainSubstring("MCP_EVENTS_CALLBACK_ORIGINS")))

	dial := func(_ context.Context, network, address string) (net.Conn, error) {
		g.Expect(network).To(Equal("tcp"))
		g.Expect(address).To(Equal("11.1.2.3:54443"))
		return nil, nil
	}
	_, err = dialAllowed(t.Context(), []netip.Addr{netip.MustParseAddr("11.1.2.3")}, nil, "agent.example:54443", nil, dial)
	g.Expect(err).NotTo(HaveOccurred())
}
