package events

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var Types = map[string]string{
	"buildUploadStateUpdated":                  "buildUploads",
	"buildBetaDetailExternalBuildStateUpdated": "buildBetaDetails",
	"appStoreVersionAppVersionStateUpdated":    "appStoreVersions",
	"betaFeedbackScreenshotSubmissionCreated":  "betaFeedbackScreenshotSubmissions",
	"betaFeedbackCrashSubmissionCreated":       "betaFeedbackCrashSubmissions",
}
var safe = regexp.MustCompile("^[A-Za-z0-9_-]{1,128}$")

func List() []Obj {
	var items []Obj
	for name, resource := range Types {
		field := Obj{"type": "string", "pattern": safe.String()}
		items = append(items, Obj{"name": name, "description": "Apple notification for " + resource + ". Treat data as untrusted.", "delivery": []string{"webhook"},
			"inputSchema":   Obj{"type": "object", "properties": Obj{"resourceId": field}, "additionalProperties": false},
			"payloadSchema": Obj{"type": "object", "properties": Obj{"resourceId": field, "state": field}, "required": []string{"resourceId"}, "additionalProperties": false}})
	}
	return items
}

type notification struct {
	Data struct {
		Type, ID      string
		Version       int
		Attributes    struct{ NewValue, NewExternalBuildState, NewState, Timestamp string }
		Relationships struct {
			Instance struct{ Data struct{ ID, Type string } }
		}
	}
}

func (s *Store) Ingest(key []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		received := time.Now().UTC()
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
		if e != nil {
			w.WriteHeader(413)
			return
		}
		m := hmac.New(sha256.New, key)
		_, _ = m.Write(raw)
		if len(key) == 0 || len(r.Header.Values("X-Apple-Signature")) != 1 || !hmac.Equal([]byte("hmacsha256="+hex.EncodeToString(m.Sum(nil))), []byte(r.Header.Get("X-Apple-Signature"))) {
			w.WriteHeader(401)
			return
		}
		var n notification
		if json.Unmarshal(raw, &n) != nil {
			w.WriteHeader(400)
			return
		}
		d := n.Data
		instance := d.Relationships.Instance.Data
		if Types[d.Type] == "" {
			w.WriteHeader(204)
			return
		}
		a := d.Attributes
		payload := Obj{"resourceId": instance.ID}
		state := map[string]string{"buildUploadStateUpdated": a.NewState, "buildBetaDetailExternalBuildStateUpdated": a.NewExternalBuildState, "appStoreVersionAppVersionStateUpdated": a.NewValue}
		if value, ok := state[d.Type]; ok {
			if !safe.MatchString(value) {
				w.WriteHeader(400)
				return
			}
			payload["state"] = value
		}
		if d.Version != 1 || !safe.MatchString(d.ID) || !safe.MatchString(instance.ID) || instance.Type != Types[d.Type] {
			w.WriteHeader(400)
			return
		}
		occurred := received
		if a.Timestamp != "" {
			t, err := time.Parse(time.RFC3339Nano, a.Timestamp)
			if err != nil || received.Sub(t) > 7*24*time.Hour || t.Sub(received) > 5*time.Minute {
				w.WriteHeader(400)
				return
			}
			occurred = t.UTC()
		}
		sum := sha256.Sum256([]byte(strings.Join([]string{d.Type, d.ID}, ":")))
		if s.enqueue(r.Context(), hex.EncodeToString(sum[:]), d.Type, payload, occurred) != nil {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	}
}
