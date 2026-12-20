# Moni Watch Cloud — GitHub Action

[![M8ven Trust](https://m8ven.ai/badge/mcp/adityawirawan002/moni-watch-action)](https://m8ven.ai/mcp/adityawirawan002/moni-watch-action?s=readme)
[![M8ven Score](https://m8ven.ai/badge/mcp/adityawirawan002-moni-watch-action-2yvj3k?v=6af29c196640e4095de19955ac06a9c0)](https://m8ven.ai/mcp/adityawirawan002-moni-watch-action-2yvj3k?s=readme)

> **Agent Discovery:** Official MCP Registry [`org.dpdns.monis/moni-watch`](https://registry.modelcontextprotocol.io/v0.1/servers/org.dpdns.monis%2Fmoni-watch/versions/latest) · `npx -y moni-watch-cli` · [A2A 0.3.0 Agent Card](https://monitor.monis.dpdns.org/.well-known/agent-card.json) · [Glama Connector](https://glama.ai/mcp/connectors/org.dpdns.monis/moni-watch) · [x402 Manifest](https://monitor.monis.dpdns.org/.well-known/x402) · [AgentRoute](https://route.monis.dpdns.org/)

Zero-dependency GitHub Actions quality gate powered by [Moni Watch Cloud](https://monitor.monis.dpdns.org).
Verify post-deploy **HTTP security headers**, **DNS / SPF / DMARC** records, **MCP `tools/list` schema drift**, **webpage / JSON content diffs**, and send **Cron Dead Man's Switch heartbeat pings** directly from any CI/CD workflow.

- **Zero runtime dependencies** (pure Node 20 ESM — no `node_modules` install step)
- **Zero API key required** for instant CI checks (`http`, `dns`, `mcp`, `diff`)
- Writes structured step outputs (`GITHUB_OUTPUT`) and a Markdown verdict table (`GITHUB_STEP_SUMMARY`)

## Quickstart Examples

### 1. Post-Deploy HTTP Security Gate

Fail the deploy workflow if your production URL stops returning `200` or drops below 3/4 security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`):

```yaml
name: Post-Deploy HTTP Security Gate
on:
  deployment_status:
  workflow_dispatch:

jobs:
  verify-http:
    runs-on: ubuntu-latest
    steps:
      - name: Check production HTTP status & security headers
        id: http_gate
        uses: ./
        with:
          mode: http
          url: https://your-app.example.com
          expected-status: '200'
          min-security-headers: '3'

      - name: Print latency & security score
        run: |
          echo "Status: ${{ steps.http_gate.outputs.status }}"
          echo "Latency: ${{ steps.http_gate.outputs.latency-ms }}ms"
          echo "Security headers: ${{ steps.http_gate.outputs.security-present }}/4"
```

### 2. MCP Schema-Drift CI Gate

Pin your Streamable HTTP MCP server's deterministic SHA-256 `tools/list` hash and fail CI whenever an unintended tool or parameter change slips in:

```yaml
name: MCP Schema-Drift Gate
on:
  push:
    branches: [main]
  schedule:
    - cron: '0 */6 * * *'

jobs:
  verify-mcp:
    runs-on: ubuntu-latest
    steps:
      - name: Verify MCP endpoint schema hash
        uses: ./
        with:
          mode: mcp
          url: https://your-mcp.example.com/mcp
          expected-schema-hash: 'f80113f4de79739e7e3c23b711dc551c8126aef01d772b4423807db0abf51ed1'
```

### 3. DNS / SPF / DMARC Guard

Ensure email authentication records (`SPF` and `_dmarc`) remain live and capture the deterministic DNS record-set hash:

```yaml
name: DNS & Email Auth Guard
on:
  schedule:
    - cron: '0 9 * * *'
  workflow_dispatch:

jobs:
  verify-dns:
    runs-on: ubuntu-latest
    steps:
      - name: Audit DNS, SPF & DMARC
        uses: ./
        with:
          mode: dns
          domain: example.com
          require-spf: 'true'
          require-dmarc: 'true'
```

### 4. Page / JSON API Diff Gate

Verify that a public status page, pricing JSON field, or regex match still matches an expected SHA-256 `content-hash`:

```yaml
      - name: Verify JSON version field did not drift
        uses: ./
        with:
          mode: diff
          url: https://api.example.com/version.json
          diff-mode: json
          diff-expr: release.major
          expected-content-hash: '06fe21c5fbf716d5b7fc1ef87cd418a375d9523ad36a951a1e3182a8f42526af'
```

### 5. Cron Job Dead Man's Switch Heartbeat

Ping your Moni Watch Cloud heartbeat monitor on success and emit an immediate failure signal if a scheduled job breaks:

```yaml
name: Nightly Backup with Heartbeat
on:
  schedule:
    - cron: '0 3 * * *'

jobs:
  backup:
    runs-on: ubuntu-latest
    steps:
      - name: Run backup
        run: ./scripts/backup.sh

      - name: Ping heartbeat (success)
        if: success()
        uses: ./
        with:
          mode: heartbeat
          heartbeat-slug: ${{ secrets.MONI_HEARTBEAT_SLUG }}
          message: 'Nightly backup succeeded'

      - name: Ping heartbeat (failure)
        if: failure()
        uses: ./
        with:
          mode: heartbeat-fail
          heartbeat-slug: ${{ secrets.MONI_HEARTBEAT_SLUG }}
          message: 'Nightly backup failed in GitHub Actions'
```

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `mode` | Yes | — | `http`, `dns`, `mcp`, `diff`, `heartbeat`, or `heartbeat-fail` |
| `url` | Mode-dependent | `''` | Target HTTPS URL (`http`, `mcp`, `diff`) |
| `domain` | Mode-dependent | `''` | Target domain name (`dns`) |
| `heartbeat-slug` | Mode-dependent | `''` | Heartbeat slug (`heartbeat`, `heartbeat-fail`) |
| `message` | No | `''` | Optional message attached to heartbeat ping |
| `min-security-headers` | No | `'0'` | Minimum security headers `0..4` (`http`) |
| `expected-status` | No | `'200'` | Expected HTTP status code (`http`; set `'any'` to skip) |
| `expected-schema-hash` | No | `''` | Expected SHA-256 `schemaHash` (`mcp`) |
| `require-spf` | No | `'false'` | Fail if SPF record is missing (`dns`) |
| `require-dmarc` | No | `'false'` | Fail if DMARC record is missing (`dns`) |
| `diff-mode` | No | `'text'` | Extraction mode: `text`, `json`, `regex`, or `raw` (`diff`) |
| `diff-expr` | No | `''` | JSON dot-path or regex expression (`diff`) |
| `expected-content-hash` | No | `''` | Expected SHA-256 `contentHash` (`diff`) |
| `base-url` | No | `https://monitor.monis.dpdns.org` | Moni Watch Cloud endpoint override |

## Outputs

| Output | Description |
| --- | --- |
| `ok` | `'true'` on gate pass, `'false'` on failure |
| `status` | HTTP status code or heartbeat state |
| `latency-ms` | Probe latency in milliseconds |
| `schema-hash` | MCP `tools/list` SHA-256 hash (`mcp`) |
| `content-hash` | Extracted content SHA-256 hash (`diff`) |
| `dns-hash` | Deterministic DNS record-set SHA-256 hash (`dns`) |
| `security-present` | Present HTTP security headers out of 4 (`http`) |
| `result-json` | Full JSON payload returned by Moni Watch Cloud |

## Optional Continuous Cloud Monitoring (Pro)

Need 24/7 scheduled checks, Discord/Telegram alerts, public status pages, or 25+ heartbeat monitors beyond CI runs?
Optional no-KYC Pro passes are available at [monitor.monis.dpdns.org/#pro](https://monitor.monis.dpdns.org/#pro) (`$2 / 7d`, `$5 / 30d`, or `$12 / 90d` USDC on Base or Solana).

## License

MIT

## Native In-Band MCP x402 Pro Key Minting

Connect any MCP 2025-03-26 client to `https://monitor.monis.dpdns.org/mcp` (8 free keyless DevOps tools + `x402_mint_pro_key` for atomic in-band USDC Pro-pass minting via `params._meta["x402/payment"]` on Base or Solana).

### Pay-Per-Call x402 Audit (`$0.01 USDC` on Base or Solana)

Agents can run an instant full-stack HTTPS security headers + TLS + DNS/SPF/DMARC audit without an API key via HTTP 402:

```bash
curl -i "https://monitor.monis.dpdns.org/api/x402/audit?url=https://example.com"
```

- **x402 Discovery**: `https://monitor.monis.dpdns.org/.well-known/x402`
- **Indexed on**: `x402scan.com`, `x402dash.com`, `payapi.market`, `402index.io`, Official MCP Registry (`org.dpdns.monis/moni-watch`), and Glama.
