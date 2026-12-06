.PHONY: build test demo dual sample replay bench

build:
	go build ./cmd/probeverge

test:
	go test ./...

demo:
	go run ./cmd/probeverge demo

dual:
	go run ./cmd/probeverge dual

sample:
	go run ./cmd/probeverge sample-v1 --out fixtures/evidence-v1.json

replay:
	go run ./cmd/probeverge replay --in fixtures/evidence-v1.json

bench:
	go run ./cmd/probeverge bench --bytes 16777216 --capacity 257 --rounds 3
