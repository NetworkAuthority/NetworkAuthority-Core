# Docker deployment

## Local setup

1. Copy `config.docker.example.json` to `config.docker.json`.
2. Create a `lists` directory. If you want to use local rule files, create the files and add their relative paths to `blocklist_files` and `allowlist_files` in the config.
3. Start the resolver:

```sh
docker compose up --build -d
docker compose ps
docker compose logs -f networkauthority-core
```

The Compose example publishes DNS on host port 53 and maps it to the unprivileged container listener on port 5353. The health endpoint stays on container loopback and is used by the image health check; it is not published to the host.

## Reloading policy

After changing the JSON config or mounted rule files, request a local reload from inside the container:

```sh
docker exec networkauthority-core wget -q -O - --post-data='' http://127.0.0.1:8080/admin/reload
```

The reload validates the complete configuration before swapping the active policy snapshot. Listener addresses and TLS certificate paths still require a container restart.

## Enabling DoH and DoT

Configure `doh_listen` and/or `dot_listen` in the container config, set `tls_cert_file` and `tls_key_file` to paths inside the container, and mount the certificate directory read-only. Then publish the corresponding host ports. DoH normally uses host port 443; DoT normally uses host port 853. The application examples use high, unprivileged container ports.

Do not commit private keys. Use certificates valid for the DNS hostname clients will configure.

## Security notes

- The example binds DNS to all container interfaces and publishes it on host port 53. Only use it on a trusted network or behind suitable firewall and abuse controls.
- Keep the health listener on loopback. Do not publish the admin reload endpoint.
- Do not expose an unauthenticated open resolver to the public internet.
- The container runs as a non-root user and listens on an unprivileged internal port.
- Back up configuration and list files; container restart does not preserve unmounted state.
