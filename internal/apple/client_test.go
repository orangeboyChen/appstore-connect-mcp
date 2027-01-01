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
		Expect(List(false)).To(HaveLen(20))
		Expect(List(true)).To(HaveLen(29))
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
				Expect(r.URL.RequestURI()).To(Equal("/" + param.ReplaceAllString(op.path, "fixture")))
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
