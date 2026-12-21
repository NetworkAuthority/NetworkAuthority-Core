# NetworkAuthority Core

The open-source DNS resolution and filtering engine powering NetworkAuthority.

NetworkAuthority Core is designed as an independent DNS data plane: the resolver continues using its last loaded configuration even when the management dashboard is unavailable.

## Current status

**Early development — not production-ready.**

The first foundation release includes:

- DNS forwarding over UDP and TCP.
- Configurable upstream resolver.
- JSON configuration with validation.
- Domain block rules with exact and subdomain matching.
- Allow rules that take precedence over block rules.
- NXDOMAIN responses for blocked names.
- A local HTTP health endpoint.
- Graceful shutdown.
- Automated tests and GitHub Actions CI.

Not implemented yet: DoH, DoT, DoQ, recursive resolution, DNSSEC validation, caching, per-device profile identification, distributed configuration, query analytics, and the management API.

## Requirements

- Go 1.23 or newer.

## Quick start

1. Copy `config.example.json` to `config.json`.
2. Adjust the listen address and upstream resolver.
3. Run:

```sh
go mod tidy
go test ./...
go run ./cmd/resolver -config config.json
```

The example listens on `127.0.0.1:5353` and exposes health at `http://127.0.0.1:8080/healthz`. It is intended for local development. It is not a public DNS deployment configuration.

## Configuration

See [config.example.json](config.example.json) for all supported settings. Unknown JSON properties are rejected to catch typos early.

## Project principles

- Free and open source.
- Privacy by default; query logging is not enabled in this foundation.
- Keep DNS request processing independent from the dashboard.
- Prefer small, testable components and explicit configuration.
- Never claim production readiness before security and reliability work is complete.

## Contributing

Run `gofmt -w .`, `go test -race ./...`, and `go vet ./...` before submitting changes.

See [docs/architecture.md](docs/architecture.md) for the system boundaries and roadmap.

## License

MIT. See [LICENSE](LICENSE).
