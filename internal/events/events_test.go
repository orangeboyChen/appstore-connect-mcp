package events

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"go.uber.org/mock/gomock"
)

func TestEvents(t *testing.T) { RegisterFailHandler(Fail); RunSpecs(t, "Events") }

type round func(*http.Request) (*http.Response, error)

func (f round) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

var _ = Describe("Callback protection", func() {
	It("pins the authority and restricts proxy networks", func() {
		for _, cidr := range []string{"0.0.0.0/0", "198.18.0.1/24", "198.18.0.0/14", "invalid"} {
			_, e := NewHook("receiver.example", cidr, false)
			Expect(e).To(HaveOccurred())
		}
		_, e := NewHook("localhost", "", false)
		Expect(e).To(HaveOccurred())
		h, e := NewHook("receiver.example", "198.18.0.0/24", false)
		Expect(e).NotTo(HaveOccurred())
		for _, u := range []string{"http://receiver.example/a", "https://receiver.example:443/a", "https://bad@receiver.example/a", "https://receiver.example/a#b", "%"} {
			Expect(h.Allowed(u)).To(BeFalse())
		}
		for _, v := range []string{"127.0.0.1", "::1", "fd00::1", "198.18.0.1", "2001:db8::1", "100.64.0.1"} {
			Expect(permitted(netip.MustParseAddr(v), nil)).To(BeFalse())
		}
		Expect(permitted(netip.MustParseAddr("198.18.0.2"), []netip.Prefix{netip.MustParsePrefix("198.18.0.0/24")})).To(BeTrue())
		Expect(permitted(netip.MustParseAddr("1.1.1.1"), nil)).To(BeTrue())
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := h.client.Transport.(*http.Transport).DialContext(ctx, "tcp", "")
		Expect(err).To(HaveOccurred())
		Expect(h.client.CheckRedirect(nil, nil)).To(Equal(http.ErrUseLastResponse))
	})
	It("signs raw bytes and verifies challenges", func() {
		h, _ := NewHook("receiver.example", "", false)
		sub := Subscription{ID: "sub_test", Endpoint: Endpoint{URL: "https://receiver.example/test", Secret: []byte("sample"), Previous: []byte("old"), Until: time.Now().Add(time.Minute)}}
		echo := true
		h.client.Transport = round(func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			m := hmac.New(sha256.New, sub.Secret)
			_, _ = io.WriteString(m, "msg_test."+r.Header.Get("Webhook-Timestamp")+".")
			_, _ = m.Write(b)
			Expect(r.Header.Get("Webhook-Signature")).To(HavePrefix("v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))))
			Expect(r.Header.Get("X-MCP-Subscription-Id")).To(Equal(sub.ID))
			if string(b) == "{}" {
				Expect(r.Header.Get("Webhook-Signature")).To(ContainSubstring(" v1,"))
			}
			if !echo {
				b = []byte("{}")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
		})
		ctx := context.Background()
		Expect(h.Post(ctx, sub, "msg_test", nil)).To(Equal(200))
		echo = false
		Expect(h.Post(ctx, sub, "msg_test", nil)).To(BeZero())
		Expect(h.Post(ctx, sub, "msg_test", []byte("{}"))).To(Equal(200))
		Expect(h.Post(ctx, Subscription{}, "", nil)).To(BeZero())
	})
})

var _ = Describe("Signed pipeline", Serial, func() {
	It("persists grants, deduplicates notifications and retries with stable IDs", func(ctx SpecContext) {
		dsn := os.Getenv("TEST_DATABASE_URL")
		Expect(dsn).NotTo(BeEmpty())
		_, e := Open("", nil, nil)
		Expect(e).To(HaveOccurred())
		hook, _ := NewHook("receiver.example", "", false)
		s, e := Open(dsn, make([]byte, 32), hook)
		Expect(e).NotTo(HaveOccurred())
		mock := NewMockCallback(gomock.NewController(GinkgoT()))
		s.hook = mock
		mock.EXPECT().Allowed(gomock.Any()).Return(true).AnyTimes()
		name := "buildUploadStateUpdated"
		p := Options{Name: name}
		p.Delivery.Mode = "webhook"
		p.Delivery.URL = "https://receiver.example/test"
		p.Delivery.Secret = "whsec_" + base64.StdEncoding.EncodeToString(make([]byte, 32))
		change := func(remove bool) Obj {
			_, err := s.Change(ctx, p, remove)
			return err
		}
		mock.EXPECT().Post(ctx, gomock.Any(), gomock.Any(), gomock.Nil()).Return(403)
		Expect(change(false)).To(HaveKeyWithValue("code", -32027))
		mock.EXPECT().Post(ctx, gomock.Any(), gomock.Any(), gomock.Nil()).Return(200).AnyTimes()
		ttl := int64(3600000)
		p.TTL = &ttl
		Expect(change(false)).To(BeNil())
		Expect(change(false)).To(BeNil())
		p.Delivery.Secret = "whsec_" + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
		Expect(change(false)).To(BeNil())
		p.Arguments.ResourceID = "other"
		Expect(change(false)).To(BeNil())
		p.Arguments.ResourceID = ""
		key := []byte("synthetic")
		post := func(body string, valid bool) int {
			r := httptest.NewRequest("POST", "/apple", strings.NewReader(body))
			if valid {
				m := hmac.New(sha256.New, key)
				_, _ = io.WriteString(m, body)
				r.Header.Set("X-Apple-Signature", "hmacsha256="+hex.EncodeToString(m.Sum(nil)))
			}
			w := httptest.NewRecorder()
			s.Ingest(key)(w, r)
			return w.Code
		}
		body := `{"data":{"type":"buildUploadStateUpdated","version":1,"id":"example","attributes":{"newState":"COMPLETE"},"relationships":{"instance":{"data":{"type":"buildUploads","id":"fixture"}}}}}`
		body = strings.Replace(body, "example", rand.Text(), 1)
		Expect(post(body, false)).To(Equal(401))
		Expect(post(strings.Repeat("x", 300000), false)).To(Equal(413))
		Expect(post("{", true)).To(Equal(400))
		Expect(post("{}", true)).To(Equal(204))
		for _, item := range []struct{ name, field, state string }{
			{"buildBetaDetailExternalBuildStateUpdated", "newExternalBuildState", "IN_BETA_REVIEW"},
			{"appStoreVersionAppVersionStateUpdated", "newValue", "READY_FOR_REVIEW"},
			{"betaFeedbackScreenshotSubmissionCreated", "", ""},
			{"betaFeedbackCrashSubmissionCreated", "", ""},
		} {
			attr := Obj{"timestamp": time.Now().UTC().Format(time.RFC3339)}
			if item.field != "" {
				attr[item.field] = item.state
			}
			raw, _ := json.Marshal(Obj{"data": Obj{"version": 1, "id": rand.Text(), "type": item.name, "attributes": attr, "relationships": Obj{"instance": Obj{"data": Obj{"type": Types[item.name], "id": "fixture"}}}}})
			Expect(post(string(raw), true)).To(Equal(204))
		}
		for _, bad := range []string{strings.Replace(body, "COMPLETE", "", 1), strings.Replace(body, "fixture", "../", 1), strings.Replace(body, "newState", "timestamp\":\"2000-01-01T00:00:00Z\",\"newState", 1)} {
			Expect(post(bad, true)).To(Equal(400))
		}
		for range 2 {
			Expect(post(body, true)).To(Equal(204))
		}
		var jobs []Delivery
		Expect(s.db.Find(&jobs).Error).To(Succeed())
		Expect(jobs).To(HaveLen(1))
		Expect(string(jobs[0].Body)).To(ContainSubstring("COMPLETE"))
		mock.EXPECT().Post(ctx, gomock.Any(), jobs[0].ID, jobs[0].Body).DoAndReturn(func(_ context.Context, sub Subscription, _ string, _ []byte) int {
			Expect(sub.Previous).To(HaveLen(32))
			return 500
		})
		Expect(s.deliver(ctx)).To(Succeed())
		Expect(s.db.Take(&jobs[0]).Error).To(Succeed())
		Expect(jobs[0].Attempts).To(Equal(1))
		jobs[0].Due = time.Now()
		Expect(s.db.Save(&jobs[0]).Error).To(Succeed())
		s.Chat = true
		mock.EXPECT().Post(ctx, gomock.Any(), jobs[0].EventID, jobs[0].Body).Return(200)
		Expect(s.deliver(ctx)).To(Succeed())
		Expect(s.deliver(ctx)).To(Succeed())
		Expect(s.db.Find(&jobs).Error).To(Succeed())
		Expect(jobs).To(BeEmpty())
		p.Delivery.Secret = ""
		Expect(change(true)).To(BeNil())
		Expect(change(true)).To(BeNil())
		s.Chat = false
		Expect(change(true)).To(HaveKeyWithValue("code", -32023))
		p.Arguments.ResourceID = "other"
		Expect(change(true)).To(BeNil())

	})
	It("lists only documented types and rejects malformed grants", func() {
		Expect(List()).To(HaveLen(5))
		s := Store{hook: &Hook{Host: "receiver.example"}}
		p := Options{}
		for _, field := range []string{"name", "url", "mode", "secret"} {
			_, err := s.Change(context.Background(), p, false)
			Expect(err).NotTo(BeNil())
			switch field {
			case "name":
				p.Name = "appStoreVersionAppVersionStateUpdated"
			case "url":
				p.Delivery.URL = "https://receiver.example/a"
			case "mode":
				p.Delivery.Mode = "webhook"
			}
		}
	})
})
