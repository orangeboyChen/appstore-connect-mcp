package apple

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestApple(t *testing.T)                                          { RegisterFailHandler(Fail); RunSpecs(t, "Apple") }

var _ = Describe("REST operations", func() {
	var c *Client
	var k *ecdsa.PrivateKey
	BeforeEach(func() {
		k, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		raw := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		var e error
		c, e = New("fixture", "sample", raw)
		Expect(e).NotTo(HaveOccurred())
	})
	It("builds each request and signs with the configured team key", func(ctx SpecContext) {
		Expect(List(false)).To(HaveLen(22))
		Expect(List(true)).To(HaveLen(31))
		for _, op := range catalog {
			args := Object{}
			for _, key := range op.keys() {
				args[key] = "fixture"
			}
			if op.fields != "" || op.name == "submit_review" {
				Expect(first(c.Call(ctx, false, op.name, args))).To(Equal("Approval required"))
				Expect(first(c.Call(ctx, true, op.name, args))).To(Equal("Approval required"))
				args["confirmed"] = true
			}
			count := 0
			c.HTTP.Transport = transport(func(r *http.Request) (*http.Response, error) {
				count++
				Expect(r.URL.Host).To(Equal("api.appstoreconnect.apple.com"))
				expected := "/" + param.ReplaceAllString(op.path, "fixture")
				if op.collection() {
					sep := "?"
					if strings.Contains(expected, "?") {
						sep = "&"
					}
					expected += sep + "limit=25"
				}
				Expect(r.URL.RequestURI()).To(Equal(expected))
				parts := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
				Expect(parts).To(HaveLen(3))
				hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
				sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
				Expect(ecdsa.Verify(&k.PublicKey, hash[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))).To(BeTrue())
				claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
				Expect(string(claims)).To(ContainSubstring("appstoreconnect-v1"))
				if args["confirmed"] != nil || r.Method != "GET" {
					b, _ := io.ReadAll(r.Body)
					Expect(json.Valid(b)).To(BeTrue())
					Expect(string(b)).NotTo(ContainSubstring("confirmed"))
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"data":[]}`))}, nil
			})
			v, failed := c.Call(ctx, true, op.name, args)
			Expect(failed).To(BeFalse(), op.name)
			Expect(v).To(MatchJSON(`{"data":[]}`))
			Expect(count).To(Equal(1))
		}
	})
	It("reconstructs paged requests on the original path and preserves filters", func(ctx SpecContext) {
		calls := 0
		c.HTTP.Transport = transport(func(r *http.Request) (*http.Response, error) {
			calls++
			Expect(r.URL.Host).To(Equal("api.appstoreconnect.apple.com"))
			Expect(r.URL.Path).To(Equal("/v1/builds"))
			q := r.URL.Query()
			Expect(q.Get("filter[app]")).To(Equal("fixture"))
			Expect(q.Get("sort")).To(Equal("-uploadedDate"))
			Expect(q.Get("limit")).To(Equal("10"))
			if calls == 2 {
				Expect(q.Get("cursor")).To(Equal("one+two=&x"))
			}
			raw := `{"data":[],"links":{"next":"https://api.appstoreconnect.apple.com/v1/builds?cursor=one%2Btwo%3D%26x&filter[app]=other"}}`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
		})
		args := Object{"app": "fixture", "limit": float64(10)}
		result, failed := c.Call(ctx, false, "list_builds", args)
		Expect(failed).To(BeFalse())
		var page Object
		Expect(json.Unmarshal([]byte(result), &page)).To(Succeed())
		Expect(page["nextCursor"]).To(Equal("one+two=&x"))
		_, failed = c.Call(ctx, false, "list_builds", Object{"app": "fixture", "limit": float64(10), "cursor": page["nextCursor"]})
		Expect(failed).To(BeFalse())
		for _, next := range []string{"https://other.example/v1/builds", "https://api.appstoreconnect.apple.com/v1/apps", "https://user@api.appstoreconnect.apple.com/v1/builds", "http://api.appstoreconnect.apple.com/v1/builds"} {
			b, _ := json.Marshal(Object{"links": Object{"next": next + "?cursor=abc"}})
			Expect(pageResult(b, "v1/builds")).NotTo(ContainSubstring("nextCursor"))
		}
		for _, invalid := range []Object{{"limit": 0.0}, {"limit": 101.0}, {"limit": 1.1}, {"cursor": "https://other.example"}, {"cursor": false}} {
			Expect(first(c.Call(ctx, false, "list_apps", invalid))).To(Equal("Invalid page"))
		}
		Expect(calls).To(Equal(2))
	})
	It("limits diagnostics to HTTP status, code and safe phrases", func() {
		for _, raw := range []string{`{"errors":[{"code":"STATE_ERROR.INVALID","detail":"Bearer sample-private-data is not ready for review"}]}`, strings.Repeat("private", 20000)} {
			v := apiFailure(&http.Response{StatusCode: 409, Body: io.NopCloser(strings.NewReader(raw))})
			Expect(v).To(ContainSubstring("409"))
			Expect(v).NotTo(ContainSubstring("private"))
			if len(raw) < 200 {
				Expect(v).To(ContainSubstring("STATE_ERROR.INVALID (not ready for review)"))
			}
		}
	})
	It("rejects arbitrary routes and surfaces ambiguous outcomes without retries", func(ctx SpecContext) {
		_, e := New("", "", nil)
		Expect(e).To(HaveOccurred())
		Expect(c.HTTP.CheckRedirect(nil, nil)).To(Equal(http.ErrUseLastResponse))
		Expect(first(c.Call(ctx, false, "get_app", Object{"app": "../"}))).To(Equal("Invalid argument"))
		Expect(first(c.Call(ctx, false, "get_app", nil))).To(Equal("Invalid tool or arguments"))
		Expect(first(c.Call(ctx, false, "unknown", nil))).To(Equal("Invalid tool or arguments"))
		Expect(first(c.Do(ctx, "bad method", "", nil))).To(Equal("Invalid request"))
		for _, code := range []int{204, 401, 200, 0} {
			calls := 0
			c.HTTP.Transport = transport(func(*http.Request) (*http.Response, error) {
				calls++
				if code == 0 {
					return nil, errors.New("private")
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader("private"))}, nil
			})
			v, failed := c.Do(ctx, "POST", "v1/reviewSubmissions", nil)
			Expect(failed).To(Equal(code != 204))
			Expect(v).NotTo(ContainSubstring("private"))
			Expect(calls).To(Equal(1))
		}
	})
})

func first(value string, _ bool) string { return value }
