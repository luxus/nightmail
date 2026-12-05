# Cloudflare Email Service setup (self-hosted)

Self-hosted Nightmail deployments on **Cloudflare Workers** or **Node / Docker** can send and receive real email on Cloudflare-hosted zones using **Cloudflare Email Sending** (outbound) and **Cloudflare Email Routing** (inbound) without an AWS account, IAM role, or Amazon SES identity.

Amazon SES remains the default (`MAIL_PROVIDER=ses`), and local simulated sending (`ENABLE_LIVE_SES=false`) remains unchanged unless Cloudflare Email settings or Worker bindings are configured.

## Transactional-only policy

Cloudflare Email Sending is strictly for **1-to-1 transactional email** (receipts, notifications, account alerts, support replies, and agent inbox conversations). Marketing blasts, newsletters, and bulk campaigns are not permitted on Cloudflare Email Service.

When `MAIL_PROVIDER=cloudflare`, Nightmail enforces this boundary automatically:

- `POST /v1/emails/send` and `POST /v1/emails/batch` reject `kind: "marketing"` and bulk-flagged messages (`Precedence: bulk/list/junk`, `List-*` headers, 10+ recipients on one message, or 10+ identical copies in one batch) with `422 CLOUDFLARE_TRANSACTIONAL_ONLY`.
- `POST /v1/campaigns/{id}/send` and `POST /v1/campaigns/{id}/schedule` fail closed with `422 CLOUDFLARE_TRANSACTIONAL_ONLY`.
- `DISPATCH_BULK_SEND` is forced off (`config.dispatch.bulk = false`); every outbound email is dispatched individually.
- Nightmail's exact-once dispatch invariants hold: `429` (`10004`) and `409` (`10206` `sending_not_ready`) back off as `provider_throttled`, deterministic `4xx` responses settle as `rejected`, and `5xx`, timeouts, or responses without a provider `message_id` settle as `acceptance_unknown` and are never replayed automatically.

## Prerequisites: DNS and zone readiness

Your domain must use Cloudflare DNS in your Cloudflare account. Enable Cloudflare Email Sending and Cloudflare Email Routing on the zone via the Wrangler CLI (`wrangler email sending enable <domain>` and `wrangler email routing enable <domain>`) or the Cloudflare Dashboard (**Email -> Email Sending** and **Email -> Email Routing**).

Verify that your zone publishes:

- **SPF (`TXT` on `@` or `cf-bounce.<domain>`)**: `v=spf1 include:_spf.mx.cloudflare.net ~all`
- **DKIM (`TXT` on `cf-bounce._domainkey.<domain>`)**: `v=DKIM1; k=rsa; p=...` (published by Cloudflare Email Sending)
- **DMARC (`TXT` on `_dmarc.<domain>`)**: e.g. `v=DMARC1; p=quarantine`
- **Inbound MX (`MX` on `<domain>`)**: `*.mx.cloudflare.net` (published by Cloudflare Email Routing, e.g. `route1.mx.cloudflare.net`)

## Environment variables

| Variable | Mode | Description |
| --- | --- | --- |
| `MAIL_PROVIDER` | Workers & Docker | `ses` (default) or `cloudflare`. Supported on self-hosted (`MULTI_TENANT=false`) deployments. |
| `ENABLE_LIVE_SES` | Workers & Docker | Keep `false` for local simulated testing. Setting `ENABLE_LIVE_SES=true` (or configuring Cloudflare Email settings/bindings under `MAIL_PROVIDER=cloudflare`) activates live Cloudflare Email Sending. |
| `CLOUDFLARE_ACCOUNT_ID` | Docker (optional on Workers) | 32-character hex Cloudflare account ID. Required with `CLOUDFLARE_EMAIL_API_TOKEN` for HTTP REST sending in Node/Docker. |
| `CLOUDFLARE_EMAIL_API_TOKEN` | Docker (optional on Workers) | Cloudflare API token with **Account -> Email Sending -> Edit**. Must be set together with `CLOUDFLARE_ACCOUNT_ID`. |
| `CLOUDFLARE_INBOUND_SECRET` | Docker bridge | Optional 32+ character shared HMAC key authenticating inbound deliveries from the companion Email Routing Worker to `POST /v1/internal/cloudflare-inbound`. When unset, the route returns `404`. |

Check `GET /v1/me` after startup: `mailProvider` reports `"cloudflare"` and `simulated` reports `false` when live Cloudflare transport is active.

## Option A: Cloudflare Workers (`send_email` binding + `email()` handler)

On Cloudflare Workers, Nightmail uses the native `send_email` Worker binding (`env.EMAIL.send(...)`) for outbound delivery and the Worker `email(message, env, ctx)` handler (`src/worker.ts`) for inbound Cloudflare Email Routing. No Cloudflare API credential or AWS credentials are needed at runtime.

1. Add `MAIL_PROVIDER` and the unrestricted `send_email` binding to your self-hosted `wrangler.jsonc`:

   ```jsonc
   {
     "vars": {
       "MULTI_TENANT": "false",
       "MAIL_PROVIDER": "cloudflare",
       "PUBLIC_URL": "https://mail.example.invalid"
     },
     "send_email": [
       {
         "name": "EMAIL"
       }
     ],
     "r2_buckets": [
       { "binding": "ATTACHMENTS", "bucket_name": "nightmail-attachments" },
       { "binding": "MAIL", "bucket_name": "nightmail-mail" }
     ]
   }
   ```

   Keep `"NIGHTMAIL_MAIL_STORE": "r2"` and `"NIGHTMAIL_MAIL_BUCKET": "nightmail-mail"` in `"vars"` so inbound raw MIME (with `Bcc` headers scrubbed) and attachments are stored in R2.

2. Configure your Worker installation variables (`NIGHTMAIL_ROOT_SECRET`, OIDC client settings), apply PostgreSQL migrations (`bun run migrate` from `api/`), and publish the Worker.

3. Point Cloudflare Email Routing for your domain (catch-all or specific addresses) to your Nightmail Worker (**Email -> Email Routing -> Routing rules -> Send to a Worker**).

4. Add and verify your domain in Nightmail (`POST /v1/domains`, `POST /v1/domains/{id}/verify`, and `POST /v1/inbound/domains/{id}/enable`), create addresses or persistent/ephemeral inboxes (`POST /v1/inboxes`), and send or reply via REST, SDK, or `/mcp`.

## Option B: Node / Docker + companion Email Routing Worker

When Nightmail runs outside Cloudflare Workers (Docker Compose, VPS, or local development with an HTTPS tunnel), outbound mail uses Cloudflare's Email Sending REST API (`/client/v4/accounts/{account_id}/email/sending/send` and `/send_raw`) and inbound mail is forwarded from [`examples/cloudflare-inbound-worker/`](../examples/cloudflare-inbound-worker/README.md) over HMAC-SHA256 to `POST /v1/internal/cloudflare-inbound`.

1. Copy `api/.env.example` to `api/.env` and configure `MAIL_PROVIDER=cloudflare`, `ENABLE_LIVE_SES=true`, `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_EMAIL_API_TOKEN`, and `CLOUDFLARE_INBOUND_SECRET`. Start `api` and `worker` (`src/server.ts` and `src/runner.ts`). No AWS credentials are required; keep private S3-compatible storage (MinIO or Cloudflare R2's S3 endpoint) configured for `runtime.storage`.

2. Publish [`examples/cloudflare-inbound-worker/`](../examples/cloudflare-inbound-worker/README.md) with `NIGHTMAIL_BASE_URL` set to your Nightmail origin and the matching `CLOUDFLARE_INBOUND_SECRET` Worker secret, then route your domain's Email Routing rule to `nightmail-cloudflare-inbound-bridge`.

The companion Worker buffers `message.raw` once, computes `X-Cloudflare-Inbound-Content-Sha256` (`sha256Hex(raw)`), signs `timestamp + "\n" + from + "\n" + to + "\n" + sha256Hex(raw)` with HMAC-SHA256, and forwards the raw RFC 5322 message to `/v1/internal/cloudflare-inbound`. Nightmail verifies the header signature in constant time within a 5-minute replay window before reading the body, confirms the body digest, scrubs `Bcc` headers, parses MIME and top-most Cloudflare `Authentication-Results` (`SPF`, `DKIM`, `DMARC`) with `postal-mime`, and routes messages into Nightmail addresses, agent inboxes, webhooks, rituals, and `/mcp` waiters.
