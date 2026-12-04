# Nightmail Cloudflare Email Routing Bridge Worker

This companion Cloudflare Email Worker forwards real inbound mail from **Cloudflare Email Routing** directly into a self-hosted **Node / Docker** Nightmail deployment over HTTPS using HMAC-SHA256 authentication.

> **Deploying Nightmail directly on Cloudflare Workers?** You do **not** need this bridge Worker — Nightmail's main Worker (`api/src/worker.ts`) already exports a native `email(message, env, ctx)` handler that ingests Cloudflare Email Routing messages directly into R2 and PostgreSQL.

## Quickstart

1. Generate a shared 32-byte hex secret and set `CLOUDFLARE_INBOUND_SECRET` in your Nightmail `api/.env`:

   ```sh
   node -e 'console.log(require("node:crypto").randomBytes(32).toString("hex"))'
   ```

2. Update `NIGHTMAIL_BASE_URL` in `wrangler.jsonc` to point at your Nightmail HTTPS origin (or a Cloudflare Tunnel URL during local Docker testing).

3. Upload the matching secret to Cloudflare Workers and deploy:

   ```sh
   npx wrangler secret put CLOUDFLARE_INBOUND_SECRET
   npx wrangler deploy
   ```

4. In the Cloudflare dashboard (**Email** -> **Email Routing** -> **Routing rules**), route your address or catch-all rule to **Send to a Worker** -> `nightmail-cloudflare-inbound-bridge`.

## Security Contract

- Every forwarded message is signed over `UTF8("${timestamp}\n${from}\n${to}\n") || rawMimeBytes` with `HMAC-SHA256(CLOUDFLARE_INBOUND_SECRET)`.
- Nightmail rejects missing/invalid signatures (`401`), timestamps outside a 5-minute replay window (`401`), and returns `404` when `CLOUDFLARE_INBOUND_SECRET` is unset.
- Permanent policy rejections (`413` oversize > 40 MiB, `422` virus/recipient policy) call `message.setReject(...)` at SMTP time; transient `5xx` errors throw so Cloudflare retries delivery safely.
