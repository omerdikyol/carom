.PHONY: build test vet bench fuzz
build:
	go build -o bin/hopper ./cmd/hopper
vet:
	go vet ./...
test: vet
	go test -race -count=1 ./...
bench:
	go test -run '^$$' -bench . -benchmem ./...
FUZZ_TIME ?= 15s
fuzz:
	go test ./internal/proxy -run '^$$' -fuzz '^FuzzSocks5Accept$$' -fuzztime $(FUZZ_TIME)
	go test ./internal/proxy -run '^$$' -fuzz '^FuzzConnectAccept$$' -fuzztime $(FUZZ_TIME)
	go test ./internal/upstream -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZ_TIME)
	go test ./internal/upstream -run '^$$' -fuzz '^FuzzValidHost$$' -fuzztime $(FUZZ_TIME)
	go test ./internal/config -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZ_TIME)
	go test ./internal/acl -run '^$$' -fuzz '^FuzzParseAndMatch$$' -fuzztime $(FUZZ_TIME)
