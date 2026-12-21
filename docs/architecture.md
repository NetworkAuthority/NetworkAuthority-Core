# NetworkAuthority Core Architecture

## Purpose

NetworkAuthority Core is the DNS data plane. It accepts client DNS requests, evaluates policy, and forwards permitted requests to configured upstream resolvers. The management website and account system are deliberately outside the DNS request path: a dashboard outage must not stop an already-running DNS node from using its loaded configuration.

## Implemented request path

1. A client sends a DNS question over UDP or TCP. Optional DoH and DoT listeners feed the same DNS handler.
2. The handler applies a bounded per-client token-bucket rate limit, then validates the DNS opcode and question count.
3. The source IP is mapped to a configured profile for UDP/TCP/DoT; DoH bearer tokens can select a profile and provide per-device rate-limit identity.
4. Global and profile block/allow rules are evaluated. Allow rules take precedence; blocked names receive NXDOMAIN.
5. A bounded in-memory LRU cache is checked. Entries are keyed by question and relevant DNS flags, exclude EDNS options that may alter answers, and expire using response TTLs.
6. Cache misses are forwarded to an upstream pool. The pool rotates its starting resolver and attempts configured upstreams within a bounded total timeout.
7. The response is returned to the client and eligible responses are cached.

## Listeners

- **UDP/TCP:** conventional DNS listeners on the configured address.
- **DoH:** optional RFC 8484 HTTP DNS-message endpoint, hosted by an HTTPS server.
- **DoT:** optional DNS-over-TLS listener.
- **Health/metrics:** optional HTTP endpoints. Keep these bound to loopback or a protected management network.

TLS listeners require a certificate and private key. Private keys must never be committed to the repository.

## Configuration and profiles

Configuration is loaded from a local JSON file at process start. Local hosts-file, plain-domain, and supported Adblock-style blocklist/allowlist files are parsed at load time; blocklist exception rules are translated into allow rules. File paths are relative to the JSON configuration file unless absolute. Unknown fields, invalid addresses, invalid domain rules, missing upstreams, invalid profile references, and unreasonable cache/upstream limits are rejected before startup. A loopback-only HTTP endpoint can atomically replace the active policy/upstream snapshot without interrupting in-flight DNS requests; each update is fully validated before the new snapshot becomes visible. Cache contents are reset on reload. Listener and TLS changes require a process restart.

Profiles can be selected by exact client IP or CIDR for UDP, TCP, and DoT clients; the most-specific matching CIDR wins, and an exact IP mapping takes precedence. DoH additionally supports bearer device tokens: the configuration stores SHA-256 token digests mapped to profile IDs, while clients present the raw high-entropy token in the HTTPS Authorization header. Unknown bearer tokens are rejected. IP mapping works only when the resolver sees the actual client address and cannot uniquely identify devices hidden behind a shared NAT. Token revocation is currently performed by removing the digest from configuration; the future control plane should issue, rotate, and revoke device credentials and distribute signed, versioned policy snapshots.

## Current limitations

- Forwarding resolver only; not a full recursive resolver.
- No DNSSEC validation.
- No DoQ listener.
- Upstream transport supports UDP, TCP, and certificate-verified DNS-over-TLS; DNS-over-HTTPS upstream transport is not yet implemented.
- UDP/TCP/DoT profiles still use source IP; bearer-token identity is currently available only for DoH.
- No signed remote configuration distribution.
- Built-in rate limits are basic abuse controls, not a substitute for edge DDoS protection or capacity planning.
- Loopback-only local configuration reload is supported; listener and TLS changes still require restart.
- Category identifiers and local category domain sets are supported; automatic remote category-feed refresh and schedules are not implemented.
- Metrics are in-memory counters, not persistent analytics.
- No management API, accounts, or device enrollment.

## Planned completion gates

1. **Resolver correctness:** protocol validation, upstream response validation, bounded failover, robust caching, and comprehensive tests.
2. **Policy engine:** categories, rule sources, profile isolation, schedules, and efficient matching.
3. **Encrypted transports:** complete DoH/DoT behavior, DoQ evaluation, TLS hardening, and encrypted upstream options.
4. **Operational reliability:** signed remote config snapshots, persistent observability, rate/resource controls beyond the built-in baseline, and deployment automation.
5. **Security and release readiness:** fuzzing, load testing, external security review, documented recovery, and supported deployment configurations.

## Deployment safety

The sample binds to loopback and a high port for local development. Do not expose an unauthenticated open resolver to the public internet. Before public use, add network-level access controls, edge abuse prevention, monitoring, capacity planning, and a security review. The built-in rate limiter is only one layer of protection. This project is not yet production-ready.
