.PHONY: build test vet bench fuzz
build:
	go build -o bin/hopper ./cmd/hopper
vet:
	go vet ./...
test: vet
	go test -race -count=1 ./...
bench:
	go test -run '^$$' -bench . -benchmem ./...
fuzz:
	go test ./internal/proxy -run '^$$' -fuzz FuzzSocks5Accept -fuzztime 20s
	go test ./internal/proxy -run '^$$' -fuzz FuzzConnectAccept -fuzztime 20s
