# Contributor guide

Use English Conventional Commits on feature branches and open pull requests against main. Keep releases manual.

Use only documented Apple endpoints. Validate against the official specification and test with synthetic data. Never log secrets, callback URLs or payloads. Keep Apple operations, RPC transport and event delivery separate. Use PostgreSQL via GORM migration and ORM methods only.

Set TEST_DATABASE_URL to a dedicated disposable PostgreSQL database. Run make check with Go 1.26.2, golangci-lint v2.12.2 and mockgen v0.6.0. Regenerate mocks with go generate ./internal/events. Require over 90% aggregate statement coverage. Never call a live Apple account in tests.
