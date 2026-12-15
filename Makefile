.PHONY: build test vet bench fuzz loadtest demo
build:
	go build -o bin/carom ./cmd/carom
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
	go test ./internal/proxy -run '^$$' -fuzz '^FuzzParseUDPHeader$$' -fuzztime $(FUZZ_TIME)
	go test ./internal/upstream -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZ_TIME)
	go test ./internal/upstream -run '^$$' -fuzz '^FuzzValidHost$$' -fuzztime $(FUZZ_TIME)
	go test ./internal/config -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZ_TIME)
	go test ./internal/acl -run '^$$' -fuzz '^FuzzParseAndMatch$$' -fuzztime $(FUZZ_TIME)

# Load and chaos report on loopback: throughput, strategy spread, upstream kill/revive, idle-tunnel memory.
loadtest: build
	go run ./tools/loadtest -carom bin/carom -duration 10s -out docs/BENCHMARKS.generated.md

# Failover demo: kill an upstream mid-traffic and watch the breaker and the probe.
demo: build
	scripts/demo-failover.sh
