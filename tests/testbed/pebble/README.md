# Local ACME Testbed: Let's Encrypt Pebble & `challtestsrv`

This directory configures [Let's Encrypt Pebble](https://github.com/letsencrypt/pebble) and `pebble-challtestsrv` for deterministic, offline-safe RFC 8555 ACME v2 integration and E2E testing (both **HTTP-01** and wildcard **DNS-01**).

## Services & Ports

When launched via `tests/testbed/docker-compose.testbed.yml`:

| Service | Internal Address | Default Host Port | Purpose |
| --- | --- | --- | --- |
| `pebble` | `https://pebble:14000/dir` | `14000` (`TESTBED_PEBBLE_ACME_PORT`) | RFC 8555 ACME v2 directory endpoint |
| `pebble` (mgmt) | `https://pebble:15000` | `15000` (`TESTBED_PEBBLE_MGMT_PORT`) | Ephemeral Root & Intermediate CA fetch (`/roots/0`) |
| `challtestsrv` (mgmt) | `http://challtestsrv:8055` | `8055` (`TESTBED_CHALLTESTSRV_MGMT_PORT`) | HTTP management API for `/set-txt`, `/clear-txt`, `/add-http01`, `/del-http01` |
| `challtestsrv` (HTTP-01) | `http://challtestsrv:5002` | `5002` (`TESTBED_CHALLTESTSRV_HTTP01_PORT`) | HTTP-01 validation target (`pebble.httpPort`) |
| `challtestsrv` (DNS-01) | `challtestsrv:8053/udp` | `8053/udp` (`TESTBED_CHALLTESTSRV_DNS01_PORT`) | Mock authoritative DNS responder for Pebble (`-dnsserver challtestsrv:8053`) |

## Fast Deterministic Validation

`PEBBLE_VA_NOSLEEP=1` is enabled in `docker-compose.testbed.yml` so Pebble skips artificial validation jitter during automated test runs.

## Fetching the Ephemeral Pebble Root CA

Pebble generates a fresh self-signed CA on every start. Fetch the PEM bundle from the management API to populate the ACME client's trusted root pool:

```bash
curl -fsSk https://127.0.0.1:15000/roots/0 -o /tmp/pebble-root-ca.pem
```

Verify the ACME directory is reachable using the downloaded CA (note: Pebble's WFE HTTPS certificate uses its built-in localhost cert; pass the WFE CA or test TLS config in your ACME client):

```bash
curl -fsSk https://127.0.0.1:14000/dir
```

## DNS-01 Challenge Management (`challtestsrv`)

The platform's `WebhookDNSProvider` speaks directly to `challtestsrv`'s HTTP API:

- Present TXT record:
  ```bash
  curl -fsS -X POST http://127.0.0.1:8055/set-txt \
    -H 'Content-Type: application/json' \
    -d '{"host":"_acme-challenge.example.test.","value":"<base64url-sha256-key-auth>"}'
  ```
- Clean up TXT record:
  ```bash
  curl -fsS -X POST http://127.0.0.1:8055/clear-txt \
    -H 'Content-Type: application/json' \
    -d '{"host":"_acme-challenge.example.test."}'
  ```
