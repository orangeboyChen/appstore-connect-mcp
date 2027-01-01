package apple

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Only a cursor value crosses the tool boundary. Rebuild every request from the catalog.
func pageQuery(args Object) (string, bool) {
	limit := 25
	if raw, ok := args["limit"]; ok {
		n, valid := raw.(float64)
		if !valid || n < 1 || n > 100 || n != float64(int(n)) {
			return "", false
		}
		limit = int(n)
		delete(args, "limit")
	}
	q := url.Values{"limit": {strconv.Itoa(limit)}}
	if raw, ok := args["cursor"]; ok {
		token, valid := raw.(string)
		if !valid || !validCursor(token) {
			return "", false
		}
		q.Set("cursor", token)
		delete(args, "cursor")
	}
	return q.Encode(), true
}

func validCursor(s string) bool {
	return len(s) > 0 && len(s) <= 2048 && !strings.ContainsAny(s, ":\r\n\t ")
}

func pageResult(raw []byte, path string) string {
	var doc map[string]json.RawMessage
	var links struct{ Next string }
	if json.Unmarshal(raw, &doc) != nil || json.Unmarshal(doc["links"], &links) != nil || links.Next == "" {
		return string(raw)
	}
	u, err := url.Parse(links.Next)
	route, _, _ := strings.Cut(path, "?")
	if err == nil && u.Scheme == "https" && u.Host == "api.appstoreconnect.apple.com" && u.User == nil && u.EscapedPath() == "/"+route && u.Fragment == "" {
		q, e := url.ParseQuery(u.RawQuery)
		if token := q.Get("cursor"); e == nil && len(q["cursor"]) == 1 && validCursor(token) {
			doc["nextCursor"], _ = json.Marshal(token)
		}
	}
	b, _ := json.Marshal(doc)
	return string(b)
}

var errorCode = regexp.MustCompile("^[A-Z][A-Z0-9_.-]{0,79}$")

// Apple may echo request data in free text. Return only known diagnostic phrases.
func apiFailure(resp *http.Response) string {
	message := fmt.Sprintf("Apple HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	var result struct {
		Errors []struct{ Code, Detail string }
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16385))
	if err == nil && len(raw) <= 16384 && json.Unmarshal(raw, &result) == nil && len(result.Errors) > 0 {
		item := result.Errors[0]
		if errorCode.MatchString(item.Code) {
			message += " " + item.Code
		}
		for _, phrase := range []string{"already submitted", "already in review", "missing required", "invalid relationship", "not in a valid state", "not ready for review", "not ready for submission", "not allowed", "not found", "has expired", "is not editable", "is invalid", "is required", "cannot be submitted", "has already been used", "is still processing", "has been rejected", "is not available"} {
			if strings.Contains(strings.ToLower(item.Detail), phrase) {
				message += " (" + phrase + ")"
				break
			}
		}
	}
	return message + ". Check state before retrying."
}
