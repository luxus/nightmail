# Cloudflare Access dashboard authentication (self-hosted)

Self-hosted Nightmail deployments (`MULTI_TENANT=false`) can authenticate dashboard sessions using **Cloudflare Access** (`CF_Authorization` cookie or `Cf-Access-Jwt-Assertion` header) instead of configuring an external OIDC provider.

## Configuration

Set both variables in `api/.env` or your Worker `vars`:

- `CF_ACCESS_TEAM_DOMAIN` — Your Zero Trust team domain, for example `my-team.cloudflareaccess.com` (normalized to `https://<team>.cloudflareaccess.com`).
- `CF_ACCESS_AUD` — The Application Audience (`AUD`) tag of the Cloudflare Access application protecting your Nightmail origin.

If `MULTI_TENANT=true` or only one of the two variables is set, Cloudflare Access authentication stays disabled.

## Access policy and provisioning

- **Every admitted user becomes `owner` of the `default` workspace.** Restrict who can sign in via your Cloudflare Access policy (for example email allowlists, IdP groups, or SSO rules in Cloudflare Zero Trust).
- **Identity linking uses `(issuer, sub)` only** (`nightmail_oidc_identities`), never email addresses. Nightmail verifies the RS256 signature against `${CF_ACCESS_TEAM_DOMAIN}/cdn-cgi/access/certs`, checks `iss`, `aud`, `exp`, `nbf`, and `sub`, and provisions the local user + `default` workspace membership inside an advisory transaction lock.

## Required Cloudflare Access bypass paths

If Cloudflare Access sits in front of your entire Nightmail hostname, programmatic API clients, agents, webhooks, and MCP clients cannot complete an interactive browser login. Create a Cloudflare Access application with a **Bypass** policy for:

- `/v1` and `/v1/*` (REST API, `/v1/agent/setup`, `/v1/agent/device`, `/v1/events/ses`)
- `/mcp` and `/mcp/*` (hosted MCP server)
- `/.well-known/*` (OAuth/MCP metadata)
- `/llms.txt`, `/docs.md`, `/docs`, `/docs/*`, `/openapi.json` (agent-readable docs and schema)
- `/health`, `/health/*`, `/i/*`, `/unsubscribe/*` (if used publicly)

Note that dashboard browser requests to `/v1/*` send the `CF_Authorization` cookie automatically and pass `Cf-Access-Jwt-Assertion`, which Nightmail verifies natively.

## Signing out

Clicking **Sign out** in Settings calls `POST /api/auth/sign-out`. When the session is authenticated solely through Cloudflare Access, Nightmail returns `redirect: "/cdn-cgi/access/logout"` so the browser clears its `CF_Authorization` session at Cloudflare Access rather than immediately signing back in.
