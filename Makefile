.PHONY: test vet build integration clean docker

VERSION ?= 0.1.0

vet:
	go vet ./...

test:
	go test -race -count=1 ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=$(VERSION)" -o querygate ./cmd/querygate

docker:
	docker build --build-arg VERSION=$(VERSION) -t querygate:$(VERSION) .

clean:
	rm -f querygate querygate-report.json querygate-diff.*
