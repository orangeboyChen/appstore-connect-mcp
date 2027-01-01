check:
	test -n "$$TEST_DATABASE_URL"
	test -z "$$(gofmt -l main*.go internal)"
	go mod verify
	go vet ./...
	golangci-lint run ./...
	go test -count=1 -p 1 -race -covermode=atomic -coverpkg=./... -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1
	go tool cover -func=coverage.out | awk '/^total:/ {pass=($$NF+0>90)} END {exit !pass}'
	go build -o /dev/null .
