FROM golang:1.25 AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

ARG TARGETOS=linux
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/hopper ./cmd/hopper

FROM gcr.io/distroless/static:nonroot

COPY --from=builder /out/hopper /usr/local/bin/hopper
USER nonroot:nonroot

EXPOSE 1080 9090

# Binding a non-loopback address needs credentials (HOPPER_AUTH) or -allow-open;
# hopper refuses to start as an open proxy otherwise.
ENTRYPOINT ["/usr/local/bin/hopper"]
CMD ["-listen", "0.0.0.0:1080"]
