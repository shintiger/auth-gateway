# auth-gateway

Lightweight, multi-tenant **Traefik `ForwardAuth` + OIDC BFF** written in Go and backed by Redis—built for Zitadel Virtual Instances (or any multi-issuer OIDC setup).

## Features
- **Multi-tenant host routing:** Map wildcard/exact hostnames to distinct OIDC issuers, cookie domains, and clients in a single `tenants.yaml`.
- **Dual-mode authentication:**
  - **API / Bearer mode** (`Authorization: Bearer`, `/api/*`, or JSON `Accept`): stateless JWKS verification → **`401 Unauthorized`** JSON on invalid/expired tokens.
  - **Browser / Cookie mode:** HMAC-signed opaque `HttpOnly; Secure; SameSite=Lax` session cookie backed by Redis, with **silent token refresh** and **`302` redirect** to the tenant's OIDC login page when expired.
- **Trusted identity headers:** Injects `X-User-Id`, `X-Tenant-Id`, `X-User-Email`, `X-Roles`, `Authorization`, and `X-Auth-Request-Access-Token`.
- **Security defaults:** PKCE (S256), CORS `OPTIONS` preflight bypass, open-redirect validation, and CSRF `Origin` checks on cookie-authenticated writes.

## Configuration

| Env Var | Default | Description |
| :--- | :--- | :--- |
| `LISTEN_ADDR` | `:4180` | HTTP listen address |
| `TENANTS_CONFIG` | `/etc/auth-gateway/tenants.yaml` | Path to multi-tenant YAML config |
| `REDIS_ADDR` | `127.0.0.1:6379` | Redis `host:port` for OIDC state & sessions |
| `COOKIE_SECRET` | *(optional)* | Secret for HMAC-signing session cookies |

See [`tenants.example.yaml`](tenants.example.yaml) for the tenant config format.

## Container Images
- Docker Hub: `shintiger/auth-gateway:latest`
- GHCR: `ghcr.io/shintiger/auth-gateway:latest`
