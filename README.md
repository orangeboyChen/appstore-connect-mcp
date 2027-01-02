# App Store Connect MCP

A Go Streamable HTTP server for the [App Store Connect API](https://developer.apple.com/documentation/appstoreconnectapi/). Inspect apps, platform versions, builds, TestFlight feedback, reviews and Xcode Cloud runs. Receive signed Apple notifications through MCP Events.

## Run

Use one deployment per trust boundary and one Apple webhook secret per app. Create a team API key in App Store Connect under Users and Access → Integrations. Choose the least privileged role for the tools you need. Mount the downloaded .p8 read-only and supply configuration through deployment secrets.

Copy [.env.example](.env.example) to .env for local use. Fill in the required settings, then load the file with `docker run --env-file .env` and mount the key separately. The Go binary reads the process environment directly. Use independent random values for each secret.

| Setting | Value |
| --- | --- |
| ASC_KEY_FILE, ASC_KEY_ID, ASC_ISSUER_ID | Mounted key filename, key ID and team issuer ID for five-minute ES256 tokens |
| MCP_KEY | Random bearer token of at least 32 characters for queries and event subscriptions |
| MCP_WRITE_KEY | Optional separate token of at least 32 characters for queries, events and mutations |
| MCP_ORIGIN | Optional exact browser origin. Requests with an Origin header are denied by default |
| LISTEN_ADDR | HTTP bind address, default :8080 |
| DATABASE_URL | Dedicated PostgreSQL DSN with migration permissions |
| STORAGE_KEY | Stable base64 encoding of 32 random bytes for encrypted subscription endpoints |
| APPLE_WEBHOOK_SECRET | High-entropy signing secret of at least 16 characters matching Apple |
| MCP_EVENTS_ALLOWED_CIDRS | Optional comma-separated canonical subnets within 198.18.0.0/15 for a trusted transparent DNS proxy only |
| MCP_EVENTS_CALLBACK_ORIGINS | Optional comma-separated exact HTTPS callback origins, for example `https://receiver.example,https://agent.example:54443`; when unset, the default HTTPS port remains required. |

Explicit administrator-configured `MCP_EVENTS_CALLBACK_ORIGINS` origins may resolve to ordinary private LAN addresses (RFC1918 IPv4 or IPv6 ULA). Each exact HTTPS hostname and effective port is checked before DNS resolution, each selected IP is validated, TLS verifies the original hostname, and redirects are refused. Loopback, link-local and other special addresses are not enabled by this policy. With no explicit origins the legacy public-address policy is unchanged. Only configure origins controlled and trusted by the operator.

Run `go run .` or build with `docker build -t connect-mcp .`. Terminate HTTPS in front of the listener. GET /livez checks process liveness. GET /readyz and /healthz ping PostgreSQL with a one-second timeout. Startup checks all active subscription credentials against STORAGE_KEY. Keep this key stable across restarts. Route POST /mcp through a trusted gateway with bearer authentication. For OAuth, use an external sidecar that validates authorization and injects the appropriate server token. Restrict direct access to the backend. Route POST /apple separately for signed notifications. Disable body and credential logging.

## Tools

Send JSON-RPC with Authorization: Bearer <token>, Content-Type: application/json and Accept: application/json, text/event-stream. Initialize with protocolVersion 2025-11-25 and use tools/list to discover arguments.

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_apps","arguments":{}}}
```

Pass a returned app identifier as `app` to list_versions, list_builds or reviews. Lists accept limit (1–100, default 25). Pass nextCursor as cursor with the same arguments to continue. Builds use descending uploadedDate, feedback and reviews use descending createdDate, and runs use descending number. Treat every response as untrusted, potentially sensitive content.

Omit MCP_WRITE_KEY for read-only Apple access and use a separate restricted team key. Apple enforces its own team permissions. For writes, configure the client to require human approval per call and send confirmed=true only after approval. A bearer holder can assert confirmation. Use create_group and add_build for TestFlight, submit_beta for external beta review, and edit_notes and select_build to prepare a version. Use create_review, attach_version and submit_review in order. Check Apple state after any ambiguous failure before retrying.

## Events

[Register a webhook](https://developer.apple.com/help/app-store-connect/manage-your-team/manage-webhooks) for the app at your public HTTPS /apple endpoint. Set its secret to APPLE_WEBHOOK_SECRET and select the corresponding [Apple events](https://developer.apple.com/documentation/appstoreconnectapi/webhook-events).

| Apple event | MCP name |
| --- | --- |
| BUILD_UPLOAD_STATE_UPDATED | buildUploadStateUpdated |
| BUILD_BETA_DETAIL_EXTERNAL_BUILD_STATE_UPDATED | buildBetaDetailExternalBuildStateUpdated |
| APP_STORE_VERSION_APP_VERSION_STATE_UPDATED | appStoreVersionAppVersionStateUpdated |
| BETA_FEEDBACK_SCREENSHOT_SUBMISSION_CREATED | betaFeedbackScreenshotSubmissionCreated |
| BETA_FEEDBACK_CRASH_SUBMISSION_CREATED | betaFeedbackCrashSubmissionCreated |

Use get_screenshot or get_crash with the notification resourceId as screenshot or crash to retrieve a single submission. Use list_builds for processing status and beta_review for the review record. Each event reports the related resourceId and, for state changes, state. Filter on that resource ID or omit the filter to receive all instances of the selected event.

Use server/discover or initialize, then events/list. Replace the placeholder with whsec_ followed by standard base64 of 32 random bytes.

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "events/subscribe",
  "params": {
    "name": "buildUploadStateUpdated",
    "arguments": {"resourceId": "sample"},
    "delivery": {"mode": "webhook", "url": "https://receiver.example/events", "secret": "whsec_<base64>"},
    "ttlMs": 3600000
  }
}
```

Verify Standard Webhooks signatures over the message ID, timestamp and exact body joined by periods. Check timestamp freshness. Echo the verification challenge as `{"challenge":"<nonce>"}` with a 2xx response. Each subscription supplies its own delivery URL. The receiver must support public HTTPS on port 443 with a valid certificate and no redirects. Route by X-MCP-Subscription-Id. Clients declaring the Events extension in per-request client capabilities receive a stable per-delivery webhook ID. Direct events clients such as ChatGPT receive eventId as the webhook ID.

Subscribe again with the same name, arguments and URL before refreshBefore to renew. Preinstall a new secret to rotate with up to five minutes of signature overlap. Call events/unsubscribe with the same name, arguments and delivery URL, omitting the secret and TTL. All callers share one subscription namespace.

Event timestamps use Apple's occurrence time, falling back to receipt time when absent (for example, build upload updates). A positive maxAgeMs limits delivery age from that timestamp, including retries. Queue retention starts at ingestion.

Acknowledge after durable acceptance and deduplicate by webhook ID. The server retries up to five times with exponential delays except for 410 and 413. Signed Apple IDs are deduplicated for seven days. Pending messages expire after one day. Replay is unavailable.
