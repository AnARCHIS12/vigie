# Vigie

<p align="center"><img src="web/public/vigie.svg" alt="" width="96"></p>

A web interface for CrowdSec: decisions, alerts, allowlists, scenarios, hub, logs, backups and Traefik integration.

Vigie is a lightweight security fork of [crowdsec_manager](https://github.com/hhftechnology/crowdsec_manager) by HHF Technology. It is not affiliated with CrowdSec or with HHF Technology. Only security fixes are maintained; the mobile app and the `independent` image are not.

**Upstream 2.4.1 and older expose a terminal and the Docker socket without any password.** Upgrade and set `API_TOKEN`.

## Quick start

Add to the compose file that already runs CrowdSec (and Traefik or Pangolin):

```yaml
services:
  vigie:
    image: ghcr.io/anarchis12/vigie:latest
    container_name: crowdsec-manager
    restart: unless-stopped
    environment:
      - API_TOKEN=${API_TOKEN}
      - ENVIRONMENT=production
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - ./config:/app/config
      - ./docker-compose.yml:/app/docker-compose.yml
      - ./vigie/backups:/app/backups
      - ./vigie/data:/app/data
```

```bash
echo "API_TOKEN=$(openssl rand -hex 32)" >> .env
```

```bash
docker compose up -d
```

Coming from crowdsec_manager: change the image, set `API_TOKEN`, keep your volumes. See [USAGE.md](USAGE.md) and [VOLUMES_AND_PATHS.md](VOLUMES_AND_PATHS.md).

## Security

- **The token is equivalent to root on the Docker host**: it can open a shell in any running container and read its files.
- Do not publish port 8080 on the internet. Serve the interface over HTTPS through your reverse proxy.
- The browser session lasts 12 hours. Changing `API_TOKEN` revokes every session.
- `TRUSTED_PROXIES` (comma separated IPs or CIDRs) lists the proxies whose `X-Forwarded-For` is believed. Without it, everyone behind the proxy shares one limit of 100 requests per minute.
- `CORS_ALLOWED_ORIGINS` is only needed for a frontend served from another origin.

## License

MIT, as announced by the upstream project. Original work by HHF Technology and contributors.
