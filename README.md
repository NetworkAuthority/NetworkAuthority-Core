# NetworkAuthority Core

The open-source DNS data plane powering NetworkAuthority. It is designed to keep resolving with its last loaded configuration independently of the website and management control plane.

## Current capabilities

- DNS forwarding over UDP and TCP.
- Optional DNS-over-HTTPS (DoH, RFC 8484) and DNS-over-TLS (DoT) listeners.
- Configurable upstream resolver pool with bounded sequential failover over UDP, TCP, certificate-verified DNS-over-TLS, or HTTPS DNS-over-HTTPS.
- Exact-domain and subdomain block/allow rules, named categories, and profile-specific category selection; allow rules take precedence.
- Per-client-IP profiles for classic DNS and DoT, plus hashed bearer-token profile selection for DoH.
- Local hosts, plain-domain, and supported Adblock-style rule-file imports.
- Atomic policy/upstream reloads through a loopback-only admin endpoint.
- Bounded in-memory LRU response cache with TTL expiry and DNSSEC-mode-aware cache keys.
- JSON configuration with strict unknown-field rejection and validation.
- Per-client token-bucket rate limiting with bounded client state.
- Local health endpoint and JSON request counters.
- Graceful shutdown, automated tests, race-enabled CI, and static analysis.

## Explicitly not production-ready yet

The project is still in active development. It does not currently implement recursive resolution, DNSSEC validation, DNS-over-QUIC (DoQ) listeners or upstream transport, authenticated device enrollment, remote category-feed refresh, schedules, persistent analytics, or a management API. Classic DNS and DoT profile selection still relies on source IP; DoH bearer tokens provide per-device identity only for DoH clients. There is no signed remote configuration distribution yet.

Do not expose this resolver as a public open resolver. The default example binds to loopback. Public deployment requires additional abuse controls, monitoring, capacity planning, hardened network policy, and a security review.

## Requirements

- Go 1.23 or newer.

## Quick start

1. Copy `config.example.json` to `config.json`.
2. Adjust the listener and upstream addresses.
3. Run:

```sh
go mod tidy
go test -race ./...
go vet ./...
go run ./cmd/resolver -config config.json
```

The example listens on `127.0.0.1:5353` for UDP/TCP and exposes health at `http://127.0.0.1:8080/healthz`. Metrics are available at `http://127.0.0.1:8080/metrics`. This is a local-development configuration.

## Encrypted DNS listeners

DoH and DoT are optional. Set `doh_listen` and/or `dot_listen`, and provide a valid certificate and private key using `tls_cert_file` and `tls_key_file`. For example:

```json
{
  "doh_listen": "127.0.0.1:8443",
  "dot_listen": "127.0.0.1:853",
  "tls_cert_file": "certs/server.crt",
  "tls_key_file": "certs/server.key"
}
```

Terminate TLS with a trusted certificate for the DNS hostname clients will use. Do not commit private keys to this repository. For internet-facing deployments, use a reverse proxy or hardened TLS setup, the built-in rate limits, monitoring, and firewall rules.

For encrypted upstream forwarding, set `upstream_network` to `"https"` and use an HTTPS DNS endpoint as `upstream` (for example, `https://cloudflare-dns.com/dns-query`). The client validates the upstream TLS certificate and only accepts DNS wire-format responses.

## Profiles

Profiles are selected by the source IP observed by the DNS listener. Add a profile under `profiles`, then map an exact client IP or CIDR network under `client_profiles`; the most-specific CIDR wins and exact IP mappings take precedence. Profile rules are combined with global rules; allow rules take precedence over block rules. IP mapping is intended for controlled networks where the resolver sees each client's actual address. A shared NAT address cannot distinguish devices behind it. DoH also supports per-device bearer tokens: store only the token's lowercase SHA-256 hex digest in `device_tokens`, mapped to a profile ID, and send the original high-entropy token in the HTTPS `Authorization: Bearer` header. Unknown bearer tokens are rejected. Never send these tokens over plain HTTP or commit raw tokens to the repository.

## Configuration

See [config.example.json](config.example.json). Configuration is validated before listeners start, and unknown JSON properties are rejected to catch spelling mistakes. `blocklist_files` and `allowlist_files` accept local files containing plain domains, hosts-file entries, and supported Adblock `||domain^` rules. `@@||domain^` exceptions in blocklists become allow rules. Relative paths are resolved from the configuration file's directory; each rule file is limited to 16 MiB. Remote feed downloading and automatic scheduled refresh are not implemented yet. Policy, upstream, profile, and device-token changes can be applied without restarting by sending `POST http://127.0.0.1:8080/admin/reload` from the local machine. The reload endpoint rejects non-loopback clients. Listener addresses and TLS certificate paths require a process restart.

## Project boundaries

This repository owns DNS request processing and policy evaluation. The static website and management dashboard will be hosted separately on GitHub Pages; account management, profile editing, device enrollment, and configuration distribution belong to a separate control-plane service.

See [docs/architecture.md](docs/architecture.md) for system boundaries and the completion roadmap. For container deployment, see [docs/deployment.md](docs/deployment.md), `Dockerfile`, and `docker-compose.yml`. CI verifies the Go test suite, static analysis, and container image build.

## Contributing

Run `gofmt -w .`, `go test -race ./...`, and `go vet ./...` before submitting changes.

## License

MIT. See [LICENSE](LICENSE).
