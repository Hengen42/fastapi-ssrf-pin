# fastapi-ssrf-pin

Small, focused `httpcore.AsyncNetworkBackend` wrapper that stops **DNS rebinding SSRF** when your FastAPI or `httpx` backend delivers outbound webhooks to user-supplied URLs.

Instead of resolving DNS at save-time and letting `httpx` resolve it a second time when opening the socket (the classic TOCTOU gap), `SsrfPinnedNetworkBackend` resolves and validates every returned IP inside `connect_tcp` and dials the validated numeric IP directly while preserving TLS SNI and certificate hostname verification.

## What it blocks

- Loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks, link-local / cloud metadata (`169.254.169.254`), CGNAT (`100.64.0.0/10`), multicast, reserved, and unspecified ranges
- IPv4-mapped IPv6 bypasses (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`)
- Mixed DNS answers where one A/AAAA record is public and another is internal
- Local / internal hostnames (`localhost`, `*.local`, `*.internal`, `metadata.google.internal`)
- HTTP redirects (`follow_redirects=False`), embedded URL credentials, non-HTTPS schemes, and Unix domain sockets

## Quickstart

```python
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from ssrf_pin import SSRFError, create_ssrf_safe_client, validate_webhook_url

app = FastAPI()


class WebhookPayload(BaseModel):
    url: str
    event: str


@app.post("/deliver")
async def deliver(body: WebhookPayload):
    try:
        safe_url = validate_webhook_url(body.url)
        async with create_ssrf_safe_client(timeout=10.0) as client:
            resp = await client.post(safe_url, json={"event": body.event})
            return {"status": resp.status_code}
    except SSRFError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
```

## Run tests

```bash
pip install -e ".[dev]"
pytest -v
```

## Full article & production kit

- **Technical deep-dive on Dev.to:** [Pinning IPs in httpcore to stop DNS rebinding SSRF on FastAPI webhooks](https://dev.to/hengen/pinning-ips-in-httpcore-to-stop-dns-rebinding-ssrf-on-fastapi-webhooks-1d2i)
- **Need the full production relay?** If you also need HMAC-SHA256 webhook signing, an idempotent SQLite retry & dead-letter worker, Google Sheets batch relay, n8n workflow JSON, and Docker Compose out of the box, see the [FastAPI SSRF-Hardened Signed Webhook & Google Sheets Relay Kit](https://whop.com/hengen/fastapi-ssrf-webhook-sheets-kit/).
- **Custom backend / automation work:** [hengen.com.tr](https://hengen.com.tr)

- **Free n8n + Python Automation Vault ($0 bundle with 3 n8n templates + both MIT guards):** [whop.com/hengen/free-automation-vault](https://whop.com/hengen/free-automation-vault/)

## License

MIT
