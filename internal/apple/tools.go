package apple

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
)

type Object = map[string]any
type operation struct {
	name, path, fields, description string
}

var queries = []operation{
	{"list_apps", "v1/apps", "", "List accessible apps"},
	{"get_app", "v1/apps/:app", "", "Read app details"},
	{"list_versions", "v1/apps/:app/appStoreVersions", "", "Check platform versions and review states"},
	{"list_builds", "v1/builds?filter[app]=:app&include=buildBetaDetail&sort=-uploadedDate", "", "Check processing and TestFlight states"},
	{"get_build", "v1/builds/:build", "", "Inspect a build"},
	{"beta_review", "v1/builds/:build/betaAppReviewSubmission", "", "Read beta review status"},
	{"beta_groups", "v1/apps/:app/betaGroups", "", "List TestFlight groups"},
	{"group_builds", "v1/betaGroups/:group/builds", "", "List group builds"},
	{"screenshots", "v1/apps/:app/betaFeedbackScreenshotSubmissions?sort=-createdDate", "", "Read screenshot feedback"},
	{"crashes", "v1/apps/:app/betaFeedbackCrashSubmissions?sort=-createdDate", "", "Read crash feedback"},
	{"reviews", "v1/apps/:app/customerReviews?sort=-createdDate", "", "Read customer reviews"},
	{"workflows", "v1/ciProducts/:product/workflows", "", "List Xcode Cloud workflows"},
	{"runs", "v1/ciWorkflows/:workflow/buildRuns?sort=-number", "", "Inspect Xcode Cloud runs"},
	{"products", "v1/ciProducts", "", "List Xcode Cloud products"},
	{"localizations", "v1/appStoreVersions/:version/appStoreVersionLocalizations", "", "Read localized metadata"},
	{"submissions", "v1/apps/:app/reviewSubmissions", "", "List review submissions"},
	{"get_version", "v1/appStoreVersions/:version", "", "Inspect a version and its review state"},
	{"get_upload", "v1/buildUploads/:upload", "", "Inspect an upload"},
	{"get_beta_detail", "v1/buildBetaDetails/:detail", "", "Inspect internal and external TestFlight states"},
	{"get_screenshot", "v1/betaFeedbackScreenshotSubmissions/:screenshot", "", "Inspect one screenshot submission by resource ID"},
	{"get_crash", "v1/betaFeedbackCrashSubmissions/:crash", "", "Inspect one crash submission by resource ID"},
	{"crash_log", "v1/betaFeedbackCrashSubmissions/:crash/crashLog", "", "Read a feedback crash log"},
}
var mutations = []operation{
	{"submit_beta", "v1/betaAppReviewSubmissions", "build", "Submit a build for external beta review"},
	{"create_group", "v1/betaGroups", "app name", "Create an internal beta group"},
	{"add_build", "v1/betaGroups/:group/relationships/builds", "build", "Add a build to a beta group"},
	{"remove_build", "v1/betaGroups/:group/relationships/builds", "build", "Remove a build from a beta group"},
	{"edit_notes", "v1/appStoreVersionLocalizations/:localization", "whatsNew", "Replace localized release notes"},
	{"select_build", "v1/appStoreVersions/:version/relationships/build", "build", "Select a version build"},
	{"create_review", "v1/reviewSubmissions", "app platform", "Create a draft review"},
	{"attach_version", "v1/reviewSubmissionItems", "review version", "Add a version to a draft review"},
	{"submit_review", "v1/reviewSubmissions/:review", "", "Submit a prepared review to Apple"},
}
var catalog = append(queries, mutations...)
var identifier = regexp.MustCompile("^[a-zA-Z0-9_-]{1,128}$")
var param = regexp.MustCompile(":[a-zA-Z]+")

func (op operation) keys() []string {
	return append(strings.Fields(strings.ReplaceAll(strings.Join(param.FindAllString(op.path, -1), " "), ":", "")), strings.Fields(op.fields)...)
}
func (op operation) collection() bool {
	switch op.name {
	case "list_apps", "list_versions", "list_builds", "beta_groups", "group_builds", "screenshots", "crashes", "reviews", "workflows", "runs", "products", "localizations", "submissions":
		return true
	}
	return false
}

func List(write bool) []Object {
	var tools []Object
	for i, op := range catalog {
		mutates := i >= len(queries)
		if mutates && !write {
			continue
		}
		props := Object{}
		required := op.keys()
		for _, k := range required {
			props[k] = Object{"type": "string", "pattern": identifier.String()}
			if k == "name" || k == "whatsNew" {
				props[k] = Object{"type": "string", "minLength": 1}
			}
		}
		desc := op.description
		if op.collection() {
			props["cursor"] = Object{"type": "string", "maxLength": 2048, "minLength": 1}
			props["limit"] = Object{"type": "integer", "minimum": 1, "maximum": 100, "default": 25}
			desc += ". Pass nextCursor as cursor with the same filters for another page."
		}
		if mutates {
			desc += ". Obtain explicit user approval for this exact action before calling. Never retry automatically."
			props["confirmed"] = Object{"type": "boolean", "const": true}
			required = append(required, "confirmed")
		}
		tools = append(tools, Object{"name": op.name, "description": desc, "inputSchema": Object{"type": "object", "properties": props, "required": required, "additionalProperties": false}, "annotations": Object{"readOnlyHint": !mutates, "destructiveHint": mutates, "idempotentHint": !mutates, "openWorldHint": true}})
	}
	return tools
}

func (c *Client) Call(ctx context.Context, write bool, name string, args Object) (string, bool) {
	for i, op := range catalog {
		if op.name != name {
			continue
		}
		keys := op.keys()
		page := ""
		if op.collection() {
			var ok bool
			page, ok = pageQuery(args)
			if !ok {
				return "Invalid page", true
			}
		}
		if i >= len(queries) {
			if !write || args["confirmed"] != true {
				return "Approval required", true
			}
			delete(args, "confirmed")
		}
		if len(args) != len(keys) {
			break
		}
		a := map[string]string{}
		for _, k := range keys {
			s, _ := args[k].(string)
			if strings.TrimSpace(s) == "" || k != "name" && k != "whatsNew" && !identifier.MatchString(s) {
				return "Invalid argument", true
			}
			a[k] = s
		}
		path := param.ReplaceAllStringFunc(op.path, func(s string) string { return a[s[1:]] })
		if page != "" {
			sep := "?"
			if strings.Contains(path, "?") {
				sep = "&"
			}
			path += sep + page
		}
		method, data := op.request(a)
		var body []byte
		if data != nil {
			body, _ = json.Marshal(Object{"data": data})
		}
		return c.Do(ctx, method, path, body)
	}
	return "Invalid tool or arguments", true
}

func (op operation) request(a map[string]string) (string, any) {
	ref := func(t, id string) Object { return Object{"type": t, "id": id} }
	link := func(t, k string) Object { return Object{"data": ref(t, a[k])} }
	switch op.name {
	case "submit_beta":
		return "POST", Object{"type": "betaAppReviewSubmissions", "relationships": Object{"build": link("builds", "build")}}
	case "create_group":
		return "POST", Object{"type": "betaGroups", "attributes": Object{"name": a["name"], "isInternalGroup": true}, "relationships": Object{"app": link("apps", "app")}}
	case "remove_build":
		return "DELETE", []Object{ref("builds", a["build"])}
	case "add_build":
		return "POST", []Object{ref("builds", a["build"])}
	case "select_build":
		return "PATCH", ref("builds", a["build"])
	case "edit_notes":
		return "PATCH", Object{"type": "appStoreVersionLocalizations", "id": a["localization"], "attributes": Object{"whatsNew": a["whatsNew"]}}
	case "create_review":
		return "POST", Object{"type": "reviewSubmissions", "attributes": Object{"platform": a["platform"]}, "relationships": Object{"app": link("apps", "app")}}
	case "attach_version":
		return "POST", Object{"type": "reviewSubmissionItems", "relationships": Object{"reviewSubmission": link("reviewSubmissions", "review"), "appStoreVersion": link("appStoreVersions", "version")}}
	case "submit_review":
		return "PATCH", Object{"type": "reviewSubmissions", "id": a["review"], "attributes": Object{"submitted": true}}
	}
	return "GET", nil
}
