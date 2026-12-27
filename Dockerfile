# syntax=docker/dockerfile:1.7

FROM golang:1.24.3-alpine3.21 AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=0.1.0
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" -o /out/querygate ./cmd/querygate

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/querygate /querygate
USER 65532:65532
ENTRYPOINT ["/querygate"]
CMD ["version"]
