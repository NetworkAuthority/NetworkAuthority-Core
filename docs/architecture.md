# NetworkAuthority Core Architecture

## Current foundation

NetworkAuthority Core is the DNS data plane. It accepts conventional DNS over UDP and TCP, evaluates the request against a local rules snapshot, and forwards permitted requests to a configured upstream resolver.

The management website is deliberately not in the request path. A dashboard outage must not stop a running resolver from using its last loaded configuration.

## Current request flow

1. A client sends a DNS question to the resolver.
2. The filtering layer checks the question name against allow rules and block rules.
3. Allow rules take precedence. A blocked name receives NXDOMAIN.
4. An allowed name is forwarded to the configured upstream.
5. The upstream answer is returned to the client.

## Planned boundaries

- **DNS data plane:** UDP/TCP, later DoH, DoT and DoQ listeners.
- **Policy engine:** profile selection, allow/block rules, categories and schedules.
- **Resolver:** upstream selection, DNSSEC validation, caching and health-aware failover.
- **Control plane:** account management, profile editing and device enrollment in a separate service.
- **Configuration distribution:** signed, versioned snapshots consumed by DNS nodes.
- **Observability:** privacy-preserving counters and configurable query logging.

## Safety and deployment notes

The example configuration binds to loopback and a high port so it is safe for local development. Do not expose a recursive resolver or an unauthenticated DNS service to the public internet. Before public deployment, add authentication for management endpoints, abuse controls, rate limits, resource limits, monitoring, and a hardened deployment configuration.

The current implementation is a development foundation, not a production-ready public DNS service. It does not yet provide encrypted DNS transports, profile identification, a recursive resolver, DNSSEC validation, caching, distributed configuration, or query analytics.
