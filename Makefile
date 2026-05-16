.PHONY: build test race vet docker

build:
	go build -o bin/quackgate ./cmd/quackgate

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

docker:
	docker build -t quackgate:local .
