package main

import (
	"context"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/orangeboyChen/appstore-connect-mcp/internal/apple"
	"github.com/orangeboyChen/appstore-connect-mcp/internal/events"
	"github.com/orangeboyChen/appstore-connect-mcp/internal/server"
)

func configure(get func(string) string) (server.Server, error) {
	var s server.Server
	bad := errors.New("invalid configuration")
	s.ListenAddr = get("LISTEN_ADDR")
	if s.ListenAddr == "" {
		s.ListenAddr = ":8080"
	}
	s.Reader = get("MCP_KEY")
	s.Writer = get("MCP_WRITE_KEY")
	s.Origin = get("MCP_ORIGIN")
	s.Webhook = []byte(get("APPLE_WEBHOOK_SECRET"))
	profile := get("EVENTS_PROFILE")
	dsn := get("DATABASE_URL")
	if len(s.Reader) < 32 || s.Writer != "" && (s.Reader == s.Writer || len(s.Writer) < 32) || len(s.Webhook) < 16 || dsn == "" || profile != "" && profile != "beta" && profile != "chatgpt" {
		return s, bad
	}
	raw, e := os.ReadFile(get("ASC_KEY_FILE"))
	if e != nil {
		return s, bad
	}
	s.Apple, e = apple.New(get("ASC_ISSUER_ID"), get("ASC_KEY_ID"), raw)
	if e != nil {
		return s, bad
	}
	hook, e := events.NewHook(get("CALLBACK_HOST"), get("MCP_EVENTS_ALLOWED_CIDRS"), profile == "chatgpt")
	if e != nil {
		return s, bad
	}
	key, err := base64.StdEncoding.Strict().DecodeString(get("STORAGE_KEY"))
	if err != nil {
		return s, bad
	}
	s.Events, e = events.Open(dsn, key, hook)
	return s, e
}
func run(ctx context.Context, s server.Server, listen func(*http.Server) error) error {
	go s.Events.Run(ctx)
	return listen(&http.Server{Addr: s.ListenAddr, Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384})
}
func main() {
	s, e := configure(os.Getenv)
	if e != nil {
		log.Fatal("Configuration or database unavailable")
	}
	if run(context.Background(), s, (*http.Server).ListenAndServe) != nil {
		log.Fatal("HTTP server stopped")
	}
}
