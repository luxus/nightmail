import { sql } from 'drizzle-orm';
import { z } from 'zod';
import { productName } from '../brand.js';
import { log } from '../log.js';
import type { Actor, Config, DbExecutor, Runtime } from '../core/types.js';

const verifiedEmail = z.email().max(320);
const JWKS_TTL_MS = 600_000;
const JWKS_REFRESH_COOLDOWN_MS = 30_000;

type JwkEntry = JsonWebKey & { kid?: string };
const jwksCache = new Map<string, { keys: JwkEntry[]; fetchedAt: number }>();

/** Clears the in-process Cloudflare Access JWKS cache (for test isolation). */
export function clearCloudflareAccessJwksCache(): void {
  jwksCache.clear();
}

function readSingleCookie(headers: Headers, name: string): string | null {
  const found = headers.get('cookie')?.split(';').map(part => part.trim()).filter(part => part.startsWith(`${name}=`)) ?? [];
  return found.length === 1 ? found[0]!.slice(name.length + 1) : null;
}

/** Extracts a Cloudflare Access JWT from `Cf-Access-Jwt-Assertion` or the `CF_Authorization` cookie. */
export function extractCloudflareAccessToken(headers: Headers): string | null {
  const header = headers.get('cf-access-jwt-assertion')?.trim();
  if (header) return header;
  const cookie = readSingleCookie(headers, 'CF_Authorization')?.trim();
  return cookie || null;
}

export function hasCloudflareAccessToken(headers: Headers): boolean {
  return extractCloudflareAccessToken(headers) !== null;
}

async function fetchAccessKeys(issuer: string, force = false): Promise<JwkEntry[]> {
  const now = Date.now();
  const cached = jwksCache.get(issuer);
  if (cached && !force && now - cached.fetchedAt < JWKS_TTL_MS) return cached.keys;
  if (cached && force && now - cached.fetchedAt <= JWKS_REFRESH_COOLDOWN_MS) return cached.keys;
  const response = await fetch(`${issuer}/cdn-cgi/access/certs`, {
    headers: { accept: 'application/json' },
    signal: AbortSignal.timeout(6000),
  });
  if (!response.ok) throw new Error(`Cloudflare Access JWKS fetch returned ${response.status}`);
  const data = (await response.json()) as { keys?: unknown };
  const keys = Array.isArray(data?.keys) ? (data.keys as JwkEntry[]) : [];
  jwksCache.set(issuer, { keys, fetchedAt: Date.now() });
  return keys;
}

function parseJwtJson(segment: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function rejectJwt(reason: string): null {
  log('warn', { code: 'CF_ACCESS_JWT_REJECTED', reason });
  return null;
}

/**
 * Verifies an RS256 Cloudflare Access JWT against the team's JWKS endpoint.
 * Admission is enforced by the Cloudflare Access policy for `CF_ACCESS_AUD`, and identity
 * linking uses `(issuer, sub)` only (never email addresses).
 */
export async function verifyCloudflareAccessJwt(
  cfg: NonNullable<Config['cloudflareAccess']>,
  token: string,
): Promise<{ issuer: string; sub: string; email: string } | null> {
  if (!token || token.length > 16384) return rejectJwt('malformed');
  const parts = token.split('.');
  if (parts.length !== 3) return rejectJwt('malformed');
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  const header = parseJwtJson(headerB64);
  const payload = parseJwtJson(payloadB64);
  if (!header || !payload) return rejectJwt('malformed');
  if (header.alg !== 'RS256' || typeof header.kid !== 'string' || !header.kid) return rejectJwt('bad_alg');

  if (payload.iss !== cfg.issuer) return rejectJwt('bad_iss');
  const audMatch = payload.aud === cfg.aud || (Array.isArray(payload.aud) && payload.aud.includes(cfg.aud));
  if (!audMatch) return rejectJwt('bad_aud');

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || payload.exp <= nowSec - 30) return rejectJwt('expired');
  if (payload.nbf !== undefined && (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf) || payload.nbf > nowSec + 30)) return rejectJwt('not_yet_valid');
  if (typeof payload.sub !== 'string' || !payload.sub || payload.sub.length > 255) return rejectJwt('bad_sub');

  const parsedEmail = verifiedEmail.safeParse(payload.email);
  if (!parsedEmail.success) return rejectJwt('bad_email');
  const email = parsedEmail.data.toLowerCase();

  try {
    let keys = await fetchAccessKeys(cfg.issuer, false);
    let jwk = keys.find(k => k.kid === header.kid && k.kty === 'RSA');
    if (!jwk) {
      keys = await fetchAccessKeys(cfg.issuer, true);
      jwk = keys.find(k => k.kid === header.kid && k.kty === 'RSA');
    }
    if (!jwk) return rejectJwt('jwks_miss');

    const key = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    );
    const valid = await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      key,
      Buffer.from(sigB64, 'base64url'),
      new TextEncoder().encode(`${headerB64}.${payloadB64}`),
    );
    return valid ? { issuer: cfg.issuer, sub: payload.sub, email } : rejectJwt('bad_sig');
  } catch {
    return rejectJwt('verify_error');
  }
}

export type CloudflareAccessIdentity = {
  id: string;
  email: string;
  name: string;
  workspace: string;
  role: 'owner' | 'admin';
};

async function findIdentity(db: DbExecutor, issuer: string, subject: string): Promise<CloudflareAccessIdentity | null> {
  const { rows: [row] } = await db.execute<CloudflareAccessIdentity>(sql`
    SELECT u.id, u.email, u.name, m.workspace_id AS workspace, m.role
    FROM nightmail_oidc_identities i
    JOIN nightmail_users u ON u.id = i.user_id
    JOIN workspace_members m ON m.user_id = u.id
    WHERE i.issuer = ${issuer} AND i.subject = ${subject}
      AND m.workspace_id = 'default' AND m.role IN ('owner', 'admin')
    LIMIT 1
  `);
  return row ?? null;
}

/** Verifies the Cloudflare Access assertion and resolves (or provisions) the self-hosted `default` workspace owner. */
export async function resolveCloudflareAccessIdentity(
  runtime: Runtime,
  headers: Headers,
  db: DbExecutor = runtime.db,
  allowProvision = true,
): Promise<CloudflareAccessIdentity | null> {
  const cfg = runtime.config.cloudflareAccess;
  if (!cfg || runtime.config.multiTenant) return null;
  const token = extractCloudflareAccessToken(headers);
  if (!token) return null;
  const claims = await verifyCloudflareAccessJwt(cfg, token);
  if (!claims) return null;

  const existing = await findIdentity(db, claims.issuer, claims.sub);
  if (existing || !allowProvision) return existing;

  return runtime.db.transaction(async tx => {
    await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended(${JSON.stringify([claims.issuer, claims.sub])}, 83062))`);
    const linked = await tx.execute<{ user_id: string }>(
      sql`SELECT user_id FROM nightmail_oidc_identities WHERE issuer = ${claims.issuer} AND subject = ${claims.sub} FOR SHARE`,
    );
    if (!linked.rows[0]?.user_id) {
      const userId = crypto.randomUUID();
      const name = (claims.email.split('@')[0] || `${productName} user`).slice(0, 200);
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended(lower(${claims.email}), 80324))`);
      await tx.execute(sql`INSERT INTO nightmail_users(id, name, email, email_verified) VALUES(${userId}, ${name}, ${claims.email}::text,
        NOT EXISTS(SELECT FROM nightmail_users WHERE email_verified AND lower(email) = lower(${claims.email}::text)))`);
      await tx.execute(sql`INSERT INTO nightmail_oidc_identities(issuer, subject, user_id) VALUES(${claims.issuer}, ${claims.sub}, ${userId})`);
      await tx.execute(sql`INSERT INTO workspace_members(id, user_id, workspace_id, role) VALUES(${crypto.randomUUID()}, ${userId}, 'default', 'owner')
        ON CONFLICT (workspace_id, user_id) DO NOTHING`);
      log('info', { code: 'SIGN_IN_USER_CREATED', userId, subject: claims.sub, admission: 'signed_in:cloudflare_access' });
    }
    return findIdentity(tx, claims.issuer, claims.sub);
  });
}

export async function cloudflareAccessUser(runtime: Runtime, headers: Headers): Promise<{ id: string; email: string } | null> {
  const identity = await resolveCloudflareAccessIdentity(runtime, headers);
  return identity ? { id: identity.id, email: identity.email } : null;
}

export async function cloudflareAccessActor(
  runtime: Runtime,
  headers: Headers,
  db: DbExecutor = runtime.db,
  allowProvision = true,
): Promise<Actor | null> {
  const m = await resolveCloudflareAccessIdentity(runtime, headers, db, allowProvision);
  if (!m) return null;
  return {
    keyId: `user_${m.id}`,
    email: m.email,
    name: m.name,
    workspaceId: m.workspace,
    role: m.role,
    permissions: ['manage'],
    domains: [],
    credential: 'dashboard',
    staff: false,
  };
}
