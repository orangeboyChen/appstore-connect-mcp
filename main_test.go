package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
)

type fake func(*http.Request) (*http.Response, error)

func (f fake) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestEntry(t *testing.T) {
	g := NewWithT(t)
	env := map[string]string{}
	get := func(k string) string { return env[k] }
	invalid := func() { _, e := configure(get); g.Expect(e).To(HaveOccurred()) }
	invalid()
	env["MCP_KEY"] = rand.Text() + rand.Text()
	env["MCP_WRITE_KEY"] = rand.Text() + rand.Text()
	env["APPLE_WEBHOOK_SECRET"] = rand.Text() + rand.Text()
	env["DATABASE_URL"] = os.Getenv("TEST_DATABASE_URL")
	invalid()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	env["ASC_KEY_FILE"] = t.TempDir() + "/fixture.p8"
	g.Expect(os.WriteFile(env["ASC_KEY_FILE"], pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600)).To(Succeed())
	invalid()
	env["ASC_ISSUER_ID"] = "team"
	env["ASC_KEY_ID"] = "example"
	invalid()

	env["STORAGE_KEY"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
	env["STORAGE_KEY"] += "!"
	invalid()
	env["STORAGE_KEY"] = strings.TrimSuffix(env["STORAGE_KEY"], "!")
	defaults, e := configure(get)
	g.Expect(e).NotTo(HaveOccurred())
	g.Expect(defaults.ListenAddr).To(Equal(":8080"))
	env["LISTEN_ADDR"] = ":9090"

	env["MCP_EVENTS_ALLOWED_CIDRS"] = "0.0.0.0/0"
	invalid()
	delete(env, "MCP_EVENTS_ALLOWED_CIDRS")
	s, e := configure(get)

	g.Expect(e).NotTo(HaveOccurred())
	s.Apple.HTTP.Transport = fake(func(r *http.Request) (*http.Response, error) {
		g.Expect(r.Method).To(Equal("GET"))
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"data":[]}`))}, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := errors.New("done")
	err := run(ctx, s, func(srv *http.Server) error {
		g.Expect(srv.Addr).To(Equal(":9090"))
		for _, path := range []string{"/healthz", "/livez", "/readyz"} {
			for _, stopped := range []bool{true, false} {
				req := httptest.NewRequest("GET", path, nil)
				if stopped {
					c, stop := context.WithCancel(req.Context())
					stop()
					req = req.WithContext(c)
				}
				w := httptest.NewRecorder()
				srv.Handler.ServeHTTP(w, req)
				want := 200
				if stopped && path != "/livez" {
					want = 503
				}
				g.Expect(w.Code).To(Equal(want))
				g.Expect(w.Body.Len()).To(BeZero())
			}
		}
		ts := httptest.NewServer(srv.Handler)
		defer ts.Close()
		send := func(method, token, origin, content, body string, status int, version ...string) string {
			req, _ := http.NewRequest(method, ts.URL+"/mcp", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", content)
			if len(version) > 0 {
				req.Header.Set("MCP-Protocol-Version", version[0])
			}
			if origin != "" {
				req.Header.Set("Origin", origin)
			}
			resp, e := ts.Client().Do(req)
			g.Expect(e).NotTo(HaveOccurred())
			defer func() { _ = resp.Body.Close() }()
			g.Expect(resp.StatusCode).To(Equal(status))
			b, e := io.ReadAll(resp.Body)
			g.Expect(e).NotTo(HaveOccurred())
			return string(b)
		}
		const mime = "application/json"
		send("POST", "", "", mime, "", 401)
		send("GET", s.Reader, "", mime, "", 405)
		send("POST", s.Reader, "https://invalid.example", mime, "", 403)
		send("POST", s.Reader, "", "text/plain", "", 415)
		send("POST", s.Reader, "", mime, strings.Repeat("x", 2<<20), 413)
		send("POST", s.Reader, "", mime, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, 202)
		rpc := func(body string) string { return send("POST", s.Reader, "", mime, body, 200) }
		g.Expect(rpc("!")).To(ContainSubstring("-32700"))
		g.Expect(rpc("{}")).To(ContainSubstring("-32600"))
		call := func(method, params string) string {
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": json.RawMessage(params)})
			return rpc(string(b))
		}
		for _, m := range []string{"ping", "server/discover", "initialize", "tools/list", "events/list"} {
			g.Expect(call(m, "{}")).To(ContainSubstring(`"result"`))
		}
		const modern = "2026-07-28"
		result := func(token, method, params, version string) map[string]any {
			body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": json.RawMessage(params)})
			raw := send("POST", token, "", mime, string(body), 200, version)
			var reply struct{ Result map[string]any }
			g.Expect(json.Unmarshal([]byte(raw), &reply)).To(Succeed())
			g.Expect(reply.Result).NotTo(BeNil(), method)
			return reply.Result
		}
		private := func(r map[string]any) {
			g.Expect(r).To(HaveKeyWithValue("resultType", "complete"))
			g.Expect(r).To(HaveKeyWithValue("ttlMs", float64(0)))
			g.Expect(r).To(HaveKeyWithValue("cacheScope", "private"))
		}
		uncached := func(r map[string]any) {
			g.Expect(r).NotTo(HaveKey("ttlMs"))
			g.Expect(r).NotTo(HaveKey("cacheScope"))
		}
		private(result(s.Reader, "server/discover", "{}", ""))
		for _, token := range []string{s.Reader, s.Writer} {
			for _, version := range []string{"", "2025-11-25", modern} {
				list := result(token, "tools/list", "{}", version)
				if version == modern {
					private(list)
				} else {
					uncached(list)
					g.Expect(list).NotTo(HaveKey("resultType"))
				}
				tools := list["tools"]
				mutation := ContainElement(HaveKeyWithValue("name", "submit_review"))
				g.Expect(tools).To(ContainElement(HaveKeyWithValue("name", "list_apps")))
				if token == s.Writer {
					g.Expect(tools).To(mutation)
				} else {
					g.Expect(tools).NotTo(mutation)
				}
			}
		}
		private(result(s.Reader, "tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`, ""))
		uncached(result(s.Reader, "initialize", `{"protocolVersion":"2025-11-25"}`, ""))
		for _, method := range []string{"events/list", "ping", "initialize"} {
			uncached(result(s.Reader, method, "{}", modern))
		}
		uncached(result(s.Reader, "tools/call", `{"name":"list_apps"}`, modern))
		g.Expect(call("events/list", `{"_meta":{"io.modelcontextprotocol/clientCapabilities":{"extensions":{"io.modelcontextprotocol/events":{}}}}}`)).To(ContainSubstring("resultType"))
		g.Expect(call("ping", "{}")).NotTo(ContainSubstring("resultType"))
		g.Expect(call("events/list", "{}")).To(ContainSubstring("buildUploadStateUpdated"))
		g.Expect(call("initialize", `{"protocolVersion":"2026-07-28"}`)).To(ContainSubstring("complete"))
		g.Expect(call("ping", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)).To(ContainSubstring(`"resultType":"complete"`))
		g.Expect(call("events/subscribe", `{"name":"buildUploadStateUpdated","delivery":{"mode":"webhook","url":"https://receiver.example/test"},"cursor":"unsupported"}`)).To(ContainSubstring("-32026"))
		g.Expect(call("unknown", "{}")).To(ContainSubstring("-32601"))
		g.Expect(call("tools/list", "{}")).NotTo(ContainSubstring("submit_review"))
		g.Expect(send("POST", s.Writer, "", mime, `{"id":1,"jsonrpc":"2.0","method":"tools/list"}`, 200)).To(ContainSubstring("submit_review"))
		g.Expect(call("tools/call", `{"name":"list_apps"}`)).To(ContainSubstring(`"isError":false`))
		g.Expect(call("tools/call", `{"name":"submit_review","arguments":{"confirmed":true,"review":"test"}}`)).To(ContainSubstring(`"isError":true`))
		g.Expect(call("tools/call", "{}")).To(ContainSubstring("-32602"))
		g.Expect(call("events/subscribe", "{}")).To(ContainSubstring("-32602"))
		g.Expect(call("events/unsubscribe", `{"name":"unknown"}`)).To(ContainSubstring("-32023"))
		return done
	})
	g.Expect(err).To(MatchError(done))
}
