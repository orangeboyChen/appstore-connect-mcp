package apple

import (
	"bytes"
	"context"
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
	"net/http"
	"time"
)

type Client struct {
	Issuer, KeyID string
	key           *ecdsa.PrivateKey
	HTTP          *http.Client
}

func New(issuer, kid string, raw []byte) (*Client, error) {
	block, _ := pem.Decode(raw)
	if block != nil && issuer != "" && kid != "" {
		v, _ := x509.ParsePKCS8PrivateKey(block.Bytes)
		if k, ok := v.(*ecdsa.PrivateKey); ok && k.Curve == elliptic.P256() {
			return &Client{issuer, kid, k, &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
		}
	}
	return nil, errors.New("invalid team key configuration")
}

func encode(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (c *Client) token() (string, error) {
	now := time.Now().Unix()
	unsigned := encode(map[string]string{"alg": "ES256", "kid": c.KeyID, "typ": "JWT"}) + "." + encode(map[string]any{"iss": c.Issuer, "aud": "appstoreconnect-v1", "iat": now, "exp": now + 300})
	digest := sha256.Sum256([]byte(unsigned))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (c *Client) Do(ctx context.Context, method, path string, body []byte) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, method, "https://api.appstoreconnect.apple.com/"+path, bytes.NewReader(body))
	if err != nil {
		return "Invalid request", true
	}
	jwt, err := c.token()
	if err != nil {
		return "Signing failed", true
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err == nil {
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode == 204 {
			return "Completed", false
		}
		if resp.StatusCode/100 == 2 {
			raw, e := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
			if e == nil && json.Valid(raw) {
				return string(raw), false
			}
		} else {
			return "Apple returned " + http.StatusText(resp.StatusCode) + ". Check state before retrying.", true
		}
	}
	return "Unknown outcome. Check state before retrying.", true
}
