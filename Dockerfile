FROM golang:1.23-alpine AS builder

WORKDIR /src
RUN apk add --no-cache ca-certificates
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/networkauthority ./cmd/resolver

FROM alpine:3.21

RUN apk add --no-cache ca-certificates wget \
    && adduser -D -H -s /sbin/nologin networkauthority
COPY --from=builder /out/networkauthority /usr/local/bin/networkauthority
USER networkauthority:networkauthority

EXPOSE 5353/udp 5353/tcp 853/tcp 8443/tcp 8080/tcp
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/networkauthority"]
CMD ["-config", "/etc/networkauthority/config.json"]
