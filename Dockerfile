FROM golang:1.26 AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

ARG TARGETOS=linux
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/carom ./cmd/carom

FROM gcr.io/distroless/static:nonroot

COPY --from=builder /out/carom /usr/local/bin/carom
USER nonroot:nonroot

EXPOSE 1080 9090

# Binding a non-loopback address needs credentials (CAROM_AUTH) or -allow-open;
# carom refuses to start as an open proxy otherwise.
ENTRYPOINT ["/usr/local/bin/carom"]
CMD ["-listen", "0.0.0.0:1080"]
