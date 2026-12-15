import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { sql } from 'drizzle-orm';
import { addressParser, decodeWords, type Email } from 'postal-mime';
import { ApiError, databaseCodeOf, ModuleLoadError } from '../../core/errors.js';
import { digest } from '../../core/http.js';
import { wakeWebhooks } from '../../core/jobs.js';
import type { Runtime } from '../../core/types.js';
import { mailAttachments, mailReceipts, type Verdicts } from '../../db/mailbox.js';
import { platformHosts } from '../../domains/claims.js';
import { log } from '../../log.js';
import { wirePreview } from '../../protocol/preview.js';
import { storeNotice, wakeTargets } from '../inboxes/wake.js';
import { mimeIndex } from '../mime-index.js';
import { PARSE_LIMIT, stripBlindRecipients } from '../mime.js';
import { boundMailBucket, mailKey, mailObjectsFor, type MailClass } from '../objects.js';
import { matchRouting, plusBase, type RoutingInput } from '../routing-match.js';
import { INBOUND_ADDRESS_STORE_LIMIT } from '../inbound/bounds.js';
import { ADDRESS, messageIdListCounted, normalizeMessageId, snippetOf } from '../store.js';
import { receivingPolicy, type IngestInput } from './input.js';
import { flatten, forwardEligibility, headersOf, literalFrom, parseInboundMime, soleAlignedSignature } from './pipeline.js';
import { storeIncoming, type Incoming, type IncomingBatchEntry } from './store.js';

export const MAX_CLOUDFLARE_INBOUND_BYTES = 40 * 1024 * 1024;
export const CLOUDFLARE_INBOUND_SKEW_MS = 5 * 60_000;
const MAX_ATTACHMENTS = 100;
const BODY_LIMIT = 1_000_000;
const RAW_HEADER_FIELD_LIMIT = 16 * 1024;
const RAW_HEADER_BLOCK_LIMIT = 64 * 1024;
const RAW_HEADER_COUNT_LIMIT = 512;
const utf8 = new TextEncoder();
const latin1 = new TextDecoder('latin1');

/**
 * Reads a ReadableStream into a single contiguous Uint8Array with a strict byte ceiling.
 * When `expectedBytes` is provided (from Content-Length or ForwardableEmailMessage.rawSize),
 * pre-allocates one exact buffer to avoid double-buffering peak memory on large messages.
 */
export async function readBoundedStream(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
  signal?: AbortSignal,
  expectedBytes?: number,
  exactLength = false,
  onGrow?: (bytes: number) => boolean,
): Promise<Uint8Array> {
  if (!body) {
    if (exactLength && expectedBytes && expectedBytes > 0) {
      throw new ApiError(400, 'REQUEST_BODY_INVALID', 'The body is shorter than its Content-Length.');
    }
    return new Uint8Array(0);
  }
  const reader = body.getReader();
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal?.addEventListener('abort', cancel, { once: true });
  try {
    if (signal?.aborted) { cancel(); throw signal.reason; }
    if (expectedBytes !== undefined && Number.isSafeInteger(expectedBytes) && expectedBytes > 0 && expectedBytes <= maxBytes) {
      const out = new Uint8Array(expectedBytes);
      let offset = 0;
      for (;;) {
        const { done, value } = await reader.read();
        signal?.throwIfAborted();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        const nextTotal = offset + value.byteLength;
        if (exactLength && nextTotal > expectedBytes) {
          void reader.cancel().catch(() => {});
          throw new ApiError(400, 'REQUEST_BODY_INVALID', 'The body is longer than its Content-Length.');
        }
        if (nextTotal > maxBytes) {
          void reader.cancel().catch(() => {});
          throw new ApiError(413, 'REQUEST_TOO_LARGE', `Request exceeds the ${maxBytes / 1024} KiB limit.`);
        }
        if (nextTotal > expectedBytes) {
          // Uncommon: caller under-reported expectedBytes while still within maxBytes; verify memory growth if provided.
          if (onGrow && !onGrow(nextTotal)) {
            void reader.cancel().catch(() => {});
            throw new ApiError(503, 'ISOLATE_MEMORY_BUSY', 'Server is temporarily busy buffering another large message.', undefined, true);
          }
          const tail: Uint8Array[] = [out.subarray(0, offset), value];
          let total = nextTotal;
          for (;;) {
            const next = await reader.read();
            signal?.throwIfAborted();
            if (next.done) break;
            if (!next.value || next.value.byteLength === 0) continue;
            total += next.value.byteLength;
            if (total > maxBytes) {
              void reader.cancel().catch(() => {});
              throw new ApiError(413, 'REQUEST_TOO_LARGE', `Request exceeds the ${maxBytes / 1024} KiB limit.`);
            }
            if (onGrow && !onGrow(total)) {
              void reader.cancel().catch(() => {});
              throw new ApiError(503, 'ISOLATE_MEMORY_BUSY', 'Server is temporarily busy buffering another large message.', undefined, true);
            }
            tail.push(next.value);
          }
          const grown = new Uint8Array(total);
          let pos = 0;
          for (const chunk of tail) { grown.set(chunk, pos); pos += chunk.byteLength; }
          return grown;
        }
        out.set(value, offset);
        offset = nextTotal;
      }
      if (exactLength && offset !== expectedBytes) {
        throw new ApiError(400, 'REQUEST_BODY_INVALID', 'The body is shorter than its Content-Length.');
      }
      return offset === expectedBytes ? out : out.subarray(0, offset);
    }

    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      signal?.throwIfAborted();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (exactLength && expectedBytes !== undefined && total > expectedBytes) {
        void reader.cancel().catch(() => {});
        throw new ApiError(400, 'REQUEST_BODY_INVALID', 'The body is longer than its Content-Length.');
      }
      if (total > maxBytes) {
        void reader.cancel().catch(() => {});
        throw new ApiError(413, 'REQUEST_TOO_LARGE', `Request exceeds the ${maxBytes / 1024} KiB limit.`);
      }
      chunks.push(value);
    }
    if (exactLength && expectedBytes !== undefined && total !== expectedBytes) {
      throw new ApiError(400, 'REQUEST_BODY_INVALID', 'The body length does not match its Content-Length.');
    }
    if (chunks.length === 0) return new Uint8Array(0);
    if (chunks.length === 1) return chunks[0]!;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return out;
  } finally {
    signal?.removeEventListener('abort', cancel);
    reader.releaseLock();
  }
}

/**
 * Extracts unfolded top-level RFC 5322 headers from a bounded 64 KiB prefix of raw MIME bytes.
 * Returns null if the header block exceeds 64 KiB without terminating, so callers can fail closed
 * on virus/spam/DMARC checks even when full-body parsing is skipped (> 6 MiB or MIME limits).
 */
export function extractRawTopLevelHeaders(raw: Uint8Array): { key: string; value: string }[] | null {
  const prefix = raw.subarray(0, Math.min(raw.byteLength, RAW_HEADER_BLOCK_LIMIT));
  const text = latin1.decode(prefix);
  const sep = text.search(/\r?\n\r?\n/);
  if (sep < 0 && raw.byteLength > RAW_HEADER_BLOCK_LIMIT) return null;
  const block = sep >= 0 ? text.slice(0, sep) : text;
  const unfolded = block.replace(/\r?\n[ \t]+/g, ' ');
  const headers: { key: string; value: string }[] = [];
  for (const line of unfolded.split(/\r?\n/)) {
    if (!line) continue;
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (!key || utf8.encode(value).byteLength > RAW_HEADER_FIELD_LIMIT) continue;
    headers.push({ key, value });
    if (headers.length >= RAW_HEADER_COUNT_LIMIT) break;
  }
  return headers;
}

export type CloudflareInboundInput = {
  envelopeFrom: string;
  envelopeTo: readonly string[];
  raw: Uint8Array;
  receivedAt?: string;
};

export type CloudflareInboundOutcome = {
  status: 'stored' | 'dropped' | 'unmatched' | 'rejected';
  workspaceId: string | null;
  messageId: string | null;
  recipients: string[];
  rejectReason?: string;
};

const hex = (bytes: ArrayBuffer | Uint8Array) =>
  Array.from(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('');

function mapAuthToken(raw: string | undefined): 'PASS' | 'FAIL' | 'GRAY' | 'PROCESSING_FAILED' | undefined {
  switch (raw?.toLowerCase()) {
    case 'pass': return 'PASS';
    case 'fail':
    case 'hardfail':
    case 'policy': return 'FAIL';
    case 'temperror':
    case 'permerror': return 'PROCESSING_FAILED';
    case 'softfail':
    case 'neutral':
    case 'none': return 'GRAY';
    default: return undefined;
  }
}

/**
 * Splits an RFC 8601 Authentication-Results header into semicolon-delimited clauses while
 * stripping nested RFC 5322 comments and ignoring semicolons inside double-quoted strings.
 * Returns null if quotes or comments are unbalanced.
 */
function splitAuthResultsClauses(raw: string): string[] | null {
  const clauses: string[] = [];
  let cur = '';
  let depth = 0;
  let quote = false;
  let esc = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (esc) {
      if (depth === 0 && !quote) cur += ch;
      esc = false;
      continue;
    }
    if (ch === '\\' && (quote || depth > 0)) {
      esc = true;
      continue;
    }
    if (depth === 0 && ch === '"') {
      quote = !quote;
      // Replace quoted content with whitespace so property values never match method=result tokens.
      if (!quote) cur += ' ';
      continue;
    }
    if (quote) continue;
    if (ch === '(') {
      if (depth === 0) cur += ' ';
      depth++;
      continue;
    }
    if (ch === ')') {
      if (depth === 0) return null;
      depth--;
      continue;
    }
    if (depth > 0) continue;
    if (ch === ';') {
      clauses.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (quote || depth !== 0 || esc) return null;
  clauses.push(cur.trim());
  return clauses;
}

type VerdictValue = 'PASS' | 'FAIL' | 'GRAY' | 'PROCESSING_FAILED';

/**
 * Merges duplicate method clauses fail-closed: FAIL overrides everything,
 * PROCESSING_FAILED overrides GRAY/PASS, and PASS upgrades GRAY.
 */
function mergeVerdict(current: VerdictValue | undefined, next: VerdictValue | undefined): VerdictValue | undefined {
  if (!next) return current;
  if (!current) return next;
  if (current === 'FAIL' || next === 'FAIL') return 'FAIL';
  if (current === 'PROCESSING_FAILED' || next === 'PROCESSING_FAILED') return 'PROCESSING_FAILED';
  if (current === 'PASS' || next === 'PASS') return 'PASS';
  return 'GRAY';
}

/**
 * Parses the top-most RFC 8601 Authentication-Results header when its leading authserv-id is
 * Cloudflare Email Routing (`mx.cloudflare.net` or `<host>.mx.cloudflare.net`, with optional
 * RFC 8601 version) into Nightmail's normalized SPF/DKIM/DMARC/spam/virus verdicts.
 * Untrusted, malformed, or lower headers are ignored so senders cannot forge passing auth verdicts.
 * When `headers` is null (e.g. an unterminated >64 KiB header block), fails closed without defaulting
 * spam/virus to PASS.
 */
export function parseAuthenticationResults(headers: readonly { key: string; value: string }[] | null): Verdicts {
  if (!headers) {
    return { spf: 'GRAY', dkim: 'GRAY', dmarc: 'GRAY', spam: 'GRAY', virus: 'GRAY' };
  }
  const topAuth = headers.find(h => h.key.toLowerCase() === 'authentication-results');
  let spf: VerdictValue | undefined;
  let dkim: VerdictValue | undefined;
  let dmarc: VerdictValue | undefined;
  let spamVerdict: VerdictValue | undefined;
  let virusVerdict: VerdictValue | undefined;
  if (topAuth) {
    const parts = splitAuthResultsClauses(topAuth.value);
    const authservId = parts?.[0]?.trim().toLowerCase() ?? '';
    if (parts && /^(?:[a-z0-9-]+\.)?mx\.cloudflare\.net(?:\s+\d+)?$/.test(authservId)) {
      for (const clause of parts.slice(1)) {
        const m = /^\s*(spf|dkim|dmarc|spam|virus)(?:\/\d+)?\s*=\s*([a-z0-9_-]+)(?=\s|$)/i.exec(clause);
        if (!m) continue;
        const method = m[1]!.toLowerCase(), mapped = mapAuthToken(m[2]);
        if (method === 'spf') spf = mergeVerdict(spf, mapped);
        else if (method === 'dkim') dkim = mergeVerdict(dkim, mapped);
        else if (method === 'dmarc') dmarc = mergeVerdict(dmarc, mapped);
        else if (method === 'spam') spamVerdict = mergeVerdict(spamVerdict, mapped);
        else if (method === 'virus') virusVerdict = mergeVerdict(virusVerdict, mapped);
      }
    }
  }
  const spamFlagged = headers.some(h => {
    const k = h.key.toLowerCase();
    const v = h.value.trim().toLowerCase();
    return (k === 'x-spam-flag' && (v === 'yes' || v === 'true')) || (k === 'x-cloudflare-spam' && v === 'fail');
  });
  const spam: VerdictValue = spamFlagged ? 'FAIL' : (spamVerdict ?? 'PASS');
  const virus: VerdictValue = virusVerdict ?? 'PASS';
  return {
    spf: spf ?? 'GRAY',
    dkim: dkim ?? 'GRAY',
    dmarc: dmarc ?? 'GRAY',
    spam,
    virus,
  };
}

export function cloudflareAuthenticatedFrom(email: Email | null, address: string, envelopeFrom: string | null, verdicts: Verdicts): { verifiedFrom: boolean; replyAuthorVerified: boolean } {
  if (!email || !ADDRESS.test(address)) return { verifiedFrom: false, replyAuthorVerified: false };
  const fieldNameOk = email.headers.every(h => /^[\x21-\x39\x3b-\x7e]+$/.test(h.key));
  const fromHeaders = email.headers.filter(h => h.key === 'from');
  if (!fieldNameOk || fromHeaders.length !== 1 || !literalFrom(fromHeaders[0]!.value, address)) {
    return { verifiedFrom: false, replyAuthorVerified: false };
  }
  const domain = address.split('@')[1]!;
  const source = envelopeFrom?.toLowerCase() ?? '';
  const spfAligned = verdicts.spf === 'PASS' && ADDRESS.test(source) && source.split('@')[1] === domain;
  const dkimHeaders = email.headers.filter(h => h.key === 'dkim-signature').map(h => h.value);
  const dkimAligned = verdicts.dkim === 'PASS' && soleAlignedSignature(dkimHeaders, domain);
  const dmarcPass = verdicts.dmarc === 'PASS';
  const noDmarc = verdicts.dmarc === undefined || verdicts.dmarc === 'GRAY';
  const replyAuthorVerified = dmarcPass || (noDmarc && (spfAligned || dkimAligned));
  if (!dmarcPass && !(noDmarc && verdicts.dkim === 'PASS')) {
    return { verifiedFrom: false, replyAuthorVerified };
  }
  if (email.headers.filter(h => h.key === 'date').length !== 1) {
    return { verifiedFrom: false, replyAuthorVerified };
  }
  if (dmarcPass && spfAligned) return { verifiedFrom: true, replyAuthorVerified };
  if (dkimAligned && dkimHeaders.length === 1 && utf8.encode(dkimHeaders[0]!).byteLength <= RAW_HEADER_FIELD_LIMIT) {
    const tags = dkimHeaders[0]!.split(';').map(t => t.trim());
    const signed = tags.filter(t => /^h\s*=/i.test(t));
    const names = signed.length === 1 ? /^h[ \t]*=[ \t]*(.+)$/i.exec(signed[0]!)?.[1]?.toLowerCase().split(':').map(n => n.trim()) : null;
    if (names?.includes('from') && names.includes('date')) return { verifiedFrom: true, replyAuthorVerified };
  }
  return { verifiedFrom: false, replyAuthorVerified };
}

const cap = (value: string | undefined | null) =>
  value && value.length > BODY_LIMIT ? { value: value.slice(0, BODY_LIMIT), truncated: true } : { value: value ?? null, truncated: false };

function isAutomatedMessage(headers: readonly { key: string; value: string }[] | null, fromAddress: string): boolean {
  if (/^(?:mailer-daemon|postmaster)@/i.test(fromAddress)) return true;
  if (!headers) return false;
  const get = (k: string) => headers.find(h => h.key.toLowerCase() === k)?.value.trim().toLowerCase() ?? '';
  const auto = get('auto-submitted').split(';')[0]!.trim();
  if (auto && auto !== 'no') return true;
  const prec = get('precedence').split(';')[0]!.trim();
  if (/^(?:bulk|junk|list|auto[-_]reply)$/.test(prec)) return true;
  if (get('x-autoreply') || get('x-autorespond')) return true;
  const ct = get('content-type');
  if (/^multipart\/report\b/.test(ct) && /report-type\s*=\s*"?(?:global-)?(?:delivery-status|disposition-notification)"?/.test(ct)) return true;
  return false;
}

type WorkspaceMatch = { workspaceId: string; region: string; recipients: string[] };

async function resolveTargetWorkspaces(runtime: Runtime, recipients: readonly string[]): Promise<WorkspaceMatch[]> {
  if (runtime.config.multiTenant) return [];
  const normalized = [...new Set(recipients.map(r => r.trim().toLowerCase()).filter(r => r.includes('@')))];
  if (!normalized.length) return [];
  const hosts = [...new Set(normalized.map(r => r.split('@')[1]!).filter(Boolean))];
  const wid = runtime.config.workspaceId;
  const { rows } = await runtime.db.execute<{ host: string; region: string }>(sql`
    SELECT coalesce(receiving_host, name) AS host, region
    FROM mailbox_domains
    WHERE workspace_id = ${wid}
      AND coalesce(receiving_host, name) = ANY(${sql.param(hosts)}::text[])
      AND status IN ('active', 'waiting_for_mx', 'provisioning')
    ORDER BY (status = 'active') DESC, created_at ASC`);
  const matchedHosts = new Map<string, string>();
  for (const row of rows) if (!matchedHosts.has(row.host)) matchedHosts.set(row.host, row.region);
  const matchedRecipients = normalized.filter(r => matchedHosts.has(r.split('@')[1]!));
  if (!matchedRecipients.length) return [];
  const firstHost = matchedRecipients[0]!.split('@')[1]!;
  return [{ workspaceId: wid, region: matchedHosts.get(firstHost) ?? runtime.config.regions[0] ?? 'us-east-1', recipients: matchedRecipients }];
}

type RouteLoad = {
  spamPolicy: string;
  delivery: NonNullable<IngestInput['delivery']> | null;
  routing: RoutingInput | null;
};

async function loadWorkspaceRouting(runtime: Runtime, wid: string, recipients: readonly string[]): Promise<RouteLoad> {
  const recJson = JSON.stringify(recipients);
  const { rows: [row] } = await runtime.db.execute<RouteLoad>(sql`
    SELECT coalesce((SELECT spam_policy FROM mail_receive_limits WHERE workspace_id = ${wid}), 'store') AS "spamPolicy",
      public.inbox_delivery(${wid}, ${recJson}::jsonb) AS delivery,
      mail_route_input(${wid}, ${recJson}::jsonb, false, ${receivingPolicy(runtime.config)}::jsonb) AS routing`);
  return row ?? { spamPolicy: 'store', delivery: null, routing: null };
}

/**
 * Ingests a raw RFC 5322 email delivered by Cloudflare Email Routing (either directly via Workers
 * `email(message, env, ctx)` or via the HMAC-authenticated `/v1/internal/cloudflare-inbound` bridge).
 */
export async function ingestCloudflareEmail(runtime: Runtime, input: CloudflareInboundInput): Promise<CloudflareInboundOutcome> {
  const recipients = [...new Set(input.envelopeTo.map(r => r.trim().toLowerCase()).filter(Boolean))];
  if (input.raw.byteLength > MAX_CLOUDFLARE_INBOUND_BYTES) {
    return { status: 'rejected', workspaceId: null, messageId: null, recipients, rejectReason: 'Message exceeds maximum size of 40 MiB.' };
  }
  if (!recipients.length) return { status: 'unmatched', workspaceId: null, messageId: null, recipients: [] };

  const targets = await resolveTargetWorkspaces(runtime, recipients);
  if (!targets.length) {
    log('info', { code: 'CLOUDFLARE_INBOUND_UNMATCHED', recipients: recipients.length });
    return { status: 'unmatched', workspaceId: null, messageId: null, recipients };
  }

  // Scrub top-level Bcc / Resent-Bcc headers in place before storing raw MIME or parsing headers.
  const scrubbed = stripBlindRecipients(input.raw, true);
  const large = scrubbed.byteLength > PARSE_LIMIT;
  const email = large ? null : await parseInboundMime(scrubbed);
  // Always parse bounded top-level RFC 5322 headers even when full-body parsing is skipped (> 6 MiB or MIME limits)
  // so virus, spam, DMARC, automated-message, and threading checks never fail open.
  const topHeaders = email ? email.headers : extractRawTopLevelHeaders(scrubbed);
  const headerOf = (k: string) => topHeaders?.find(h => h.key.toLowerCase() === k)?.value;
  const verdicts = parseAuthenticationResults(topHeaders);
  if (verdicts.virus !== 'PASS') {
    return { status: 'rejected', workspaceId: targets[0]!.workspaceId, messageId: null, recipients, rejectReason: 'Message rejected by virus policy.' };
  }

  const receivedAt = input.receivedAt && Number.isFinite(Date.parse(input.receivedAt))
    ? new Date(input.receivedAt).toISOString()
    : new Date().toISOString();
  const envelopeFrom = input.envelopeFrom ? input.envelopeFrom.trim().toLowerCase() : null;
  const fallbackFrom = envelopeFrom && envelopeFrom.includes('@') ? envelopeFrom : '';
  const rawFromHeader = !email ? headerOf('from') : undefined;
  const parsedFrom = flatten(email?.from)[0]
    ?? (rawFromHeader ? flatten(addressParser(rawFromHeader))[0] : undefined)
    ?? (fallbackFrom ? flatten(addressParser(fallbackFrom))[0] : undefined)
    ?? { name: null, address: fallbackFrom };

  let lastOutcome: CloudflareInboundOutcome = { status: 'unmatched', workspaceId: null, messageId: null, recipients };

  for (const target of targets) {
    const wid = target.workspaceId;
    const sortedRecipients = [...target.recipients].sort();
    const rawHash = createHash('sha256')
      .update(`${wid}\n${sortedRecipients.join(',')}\n`, 'utf8')
      .update(scrubbed)
      .digest('hex');
    const sesMessageId = `cf-${rawHash.slice(0, 40)}`;
    const messageRowId = `msg_${(await digest(`${wid}:${sesMessageId}`)).slice(0, 32)}`;
    const bucket = boundMailBucket(runtime) ?? 'local:';
    const objects = mailObjectsFor(runtime, wid, bucket);

    // Retry once on 40001 if inbox ownership or retention changed mid-flight.
    for (let attempt = 0; attempt < 2; attempt++) {
      const routeInfo = await loadWorkspaceRouting(runtime, wid, sortedRecipients);
      const spam = verdicts.spam !== 'PASS';
      if (spam && routeInfo.spamPolicy === 'quarantine') {
        await runtime.db.insert(mailReceipts).values({
          workspaceId: wid, sesMessageId, region: target.region, bucket, objectKey: `quarantine/${sesMessageId}`,
          recipients: sortedRecipients, notification: { provider: 'cloudflare', envelopeFrom }, status: 'failed', error: 'MAILBOX_SPAM_QUARANTINED', processedAt: new Date().toISOString(),
        }).onConflictDoNothing();
        lastOutcome = { status: 'dropped', workspaceId: wid, messageId: null, recipients: sortedRecipients };
        break;
      }
      if (routeInfo.delivery?.drop) {
        await runtime.db.insert(mailReceipts).values({
          workspaceId: wid, sesMessageId, region: target.region, bucket, objectKey: `dropped/${sesMessageId}`,
          recipients: sortedRecipients, notification: { provider: 'cloudflare', envelopeFrom }, status: 'processed', error: 'EPHEMERAL_RETIRED', processedAt: new Date().toISOString(),
        }).onConflictDoNothing();
        lastOutcome = { status: 'dropped', workspaceId: wid, messageId: null, recipients: sortedRecipients };
        break;
      }

      let plan = routeInfo.routing ? matchRouting(routeInfo.routing, sortedRecipients, spam, verdicts.dmarc ?? '', receivedAt) : null;
      if (plan?.recipients.length && !plan.grants?.length && plan.recipients.every(r => r.dropped)) {
        await runtime.db.insert(mailReceipts).values({
          workspaceId: wid, sesMessageId, region: target.region, bucket, objectKey: `dropped/${sesMessageId}`,
          recipients: sortedRecipients, notification: { provider: 'cloudflare', envelopeFrom }, status: 'processed', processedAt: new Date().toISOString(),
        }).onConflictDoNothing();
        lastOutcome = { status: 'dropped', workspaceId: wid, messageId: null, recipients: sortedRecipients };
        break;
      }

      const owners = routeInfo.routing?.owners;
      const needsDefault = plan?.recipients.some(r => {
        const owner = owners?.[r.address] ?? owners?.[plusBase(r.address)];
        const p = routeInfo.routing?.programs;
        const possible = p && [...p.attachments.filter(b => b.target === r.address || b.target === owner?.id || r.inboxes.includes(b.target)).map(b => p.rituals[b.ritual])]
          .some(ir => ir.refs.some(ref => ref.startsWith('inbox:') && p.refs[ref] !== owner?.id));
        return !r.dropped && (possible || r.limited || r.inboxes.length !== 1 || r.inboxes[0] !== owner?.id);
      });
      const keptByPlan = (pl: typeof plan) => pl
        ? pl.recipients.some(r => r.inboxes.some(id => routeInfo.routing?.boxes?.[id]?.kept))
        : routeInfo.delivery?.lifecycle === 'kept';

      let lifecycle: MailClass = !routeInfo.routing?.programs && keptByPlan(plan)
        ? 'kept'
        : !needsDefault && routeInfo.delivery?.lifecycle === 'ephemeral'
          ? 'ephemeral'
          : 'default';
      const prefixInbox = lifecycle === 'ephemeral' ? routeInfo.delivery?.prefixInbox : null;
      let rawKey = mailKey(wid, lifecycle, prefixInbox, messageRowId);

      // Ensure a pending receipt row exists (idempotent on duplicate Cloudflare delivery).
      await runtime.db.insert(mailReceipts).values({
        workspaceId: wid,
        sesMessageId,
        region: target.region,
        bucket,
        objectKey: rawKey,
        recipients: sortedRecipients,
        notification: { provider: 'cloudflare', envelopeFrom, receivedAt },
        status: 'pending',
      }).onConflictDoNothing();

      const { rows: [existingReceipt] } = await runtime.db.execute<{ status: string }>(sql`
        SELECT status FROM mail_receipts WHERE workspace_id = ${wid} AND ses_message_id = ${sesMessageId}`);
      if (existingReceipt && existingReceipt.status !== 'pending') {
        lastOutcome = { status: existingReceipt.status === 'processed' ? 'stored' : 'dropped', workspaceId: wid, messageId: messageRowId, recipients: sortedRecipients };
        break;
      }

      const skipAttachments = (email?.attachments.length ?? 0) > MAX_ATTACHMENTS;
      const parts = skipAttachments ? [] : email?.attachments ?? [];
      const batch = await digest(JSON.stringify([messageRowId, receivedAt, sortedRecipients, bucket, lifecycle, prefixInbox ?? null, attempt]));
      const ids = parts.length ? await Promise.all(parts.map(async (_, i) => `matt_${(await digest(`${messageRowId}:${i}`)).slice(0, 32)}`)) : [];
      const attachmentKeys = ids.map(attId => mailKey(wid, lifecycle, prefixInbox, messageRowId, { batch, id: attId }));
      // Register every written object (raw .eml + attachments) as a candidate before uploading so failed ingests,
      // multi-recipient deduplication, or 40001 retries never orphan R2 or local: objects.
      const candidateKeys = [rawKey, ...attachmentKeys];
      await runtime.db.execute(sql`INSERT INTO mail_candidate_uploads(batch,workspace_id,ses_message_id,bucket,region,message_id,keys)
        VALUES(${batch},${wid},${sesMessageId},${bucket},${target.region},${messageRowId},ARRAY(SELECT jsonb_array_elements_text(${JSON.stringify(candidateKeys)}::jsonb)))
        ON CONFLICT(batch) DO UPDATE SET keys=excluded.keys, check_at=now()+interval '1 hour'`);

      // Upload scrubbed raw MIME and parsed attachments to R2 or local object store.
      await objects.put(rawKey, scrubbed, 'message/rfc822');

      const attachments: (typeof mailAttachments.$inferInsert)[] = [];
      if (parts.length) {
        for (const [index, part] of parts.entries()) {
          const bytes = part.content instanceof ArrayBuffer
            ? new Uint8Array(part.content)
            : typeof part.content === 'string'
              ? utf8.encode(part.content)
              : new Uint8Array(part.content.buffer, part.content.byteOffset, part.content.byteLength);
          const contentType = /^[\w.+-]+\/[\w.+-]+$/.test(part.mimeType) ? part.mimeType : 'application/octet-stream';
          const key = attachmentKeys[index]!;
          await objects.put(key, bytes, contentType);
          attachments.push({
            id: ids[index]!,
            workspaceId: wid,
            messageId: messageRowId,
            filename: (part.filename ?? `attachment-${index + 1}`).slice(0, 255),
            contentType,
            sizeBytes: bytes.byteLength,
            contentId: normalizeMessageId(part.contentId),
            disposition: part.disposition === 'inline' || part.related ? 'inline' : 'attachment',
            sha256: hex(await crypto.subtle.digest('SHA-256', bytes as BufferSource)),
            bucket,
            storageKey: key,
          });
        }
      }

      const status = email ? 'received' : 'unparsed';
      const refs = messageIdListCounted(email?.references ?? headerOf('references'));
      const text = cap(email?.text), html = cap(email?.html);
      const rawDate = email?.date ?? headerOf('date');
      const sentMs = rawDate ? Date.parse(rawDate) : NaN;
      const sentAt = sentMs >= -62135596800000 && sentMs <= 253402300799999 ? new Date(sentMs).toISOString() : null;
      const toList = flatten(email?.to), ccList = flatten(email?.cc), replyToList = flatten(email?.replyTo);
      const msgVerdicts: Verdicts = { ...verdicts };
      if (toList.length > INBOUND_ADDRESS_STORE_LIMIT) msgVerdicts.toCount = toList.length;
      if (ccList.length > INBOUND_ADDRESS_STORE_LIMIT) msgVerdicts.ccCount = ccList.length;
      if (replyToList.length > INBOUND_ADDRESS_STORE_LIMIT) msgVerdicts.replyToCount = replyToList.length;
      if (refs.count > INBOUND_ADDRESS_STORE_LIMIT) msgVerdicts.referencesCount = refs.count;

      const { verifiedFrom, replyAuthorVerified } = cloudflareAuthenticatedFrom(email, parsedFrom.address, envelopeFrom, msgVerdicts);
      const rawSubject = email?.subject ?? (headerOf('subject') ? decodeWords(headerOf('subject')!) : '');
      const message: Incoming = {
        id: messageRowId,
        workspaceId: wid,
        direction: 'inbound',
        region: target.region,
        sesMessageId,
        messageId: normalizeMessageId(email?.messageId ?? headerOf('message-id')),
        inReplyTo: normalizeMessageId(email?.inReplyTo ?? headerOf('in-reply-to')),
        references: refs.items,
        subject: rawSubject.slice(0, 998),
        fromAddress: parsedFrom.address,
        fromName: parsedFrom.name,
        to: toList.slice(0, INBOUND_ADDRESS_STORE_LIMIT),
        cc: ccList.slice(0, INBOUND_ADDRESS_STORE_LIMIT),
        bcc: [],
        replyTo: replyToList.slice(0, INBOUND_ADDRESS_STORE_LIMIT),
        envelopeFrom,
        envelopeTo: sortedRecipients,
        sentAt,
        receivedAt,
        text: text.value,
        html: html.value,
        bodyTruncated: text.truncated || html.truncated || status === 'unparsed' || skipAttachments,
        snippet: snippetOf(text.value, html.value),
        mime: email ? mimeIndex(scrubbed) : null,
        headers: headersOf(email),
        attachmentCount: attachments.length,
        sizeBytes: scrubbed.byteLength,
        rawBucket: bucket,
        rawKey,
        lifecycle,
        verdicts: msgVerdicts,
        spam,
        automated: isAutomatedMessage(topHeaders, parsedFrom.address),
        status,
      };
      msgVerdicts.forwardEligible = forwardEligibility(message, topHeaders?.map(h => h.key) ?? []);

      if (routeInfo.routing) Object.assign(msgVerdicts, { ritualVerified: replyAuthorVerified });
      if (routeInfo.routing?.programs) {
        const { ritualPipeline, projectEmail } = await import('../../rituals/pipeline.js');
        const evaluated = await ritualPipeline(runtime, wid, routeInfo.routing, projectEmail(message, attachments, replyAuthorVerified), undefined, false, receivedAt);
        plan = evaluated.plan;
        Object.assign(msgVerdicts, { ritualScores: evaluated.answers }, evaluated.omenCalls ? { omenCalls: evaluated.omenCalls } : {}, evaluated.acted.length ? { ritualsActed: evaluated.acted } : {});
      }
      if (lifecycle !== 'kept' && keptByPlan(plan)) {
        const prevRawKey = rawKey;
        lifecycle = 'kept';
        rawKey = mailKey(wid, 'kept', null, messageRowId);
        const promoBatch = await digest(JSON.stringify([messageRowId, 'kept', rawKey, attempt]));
        await runtime.db.execute(sql`INSERT INTO mail_candidate_uploads(batch,workspace_id,ses_message_id,bucket,region,message_id,keys)
          VALUES(${promoBatch},${wid},${sesMessageId},${bucket},${target.region},${messageRowId},ARRAY[${rawKey}])
          ON CONFLICT(batch) DO UPDATE SET keys=excluded.keys, check_at=now()+interval '1 hour'`);
        await objects.put(rawKey, scrubbed, 'message/rfc822');
        if (bucket === 'local:' && prevRawKey !== rawKey) {
          await objects.delete([prevRawKey]).catch(() => {});
        }
        Object.assign(message, { rawKey, lifecycle: 'kept' });
      }

      const preview = message.lifecycle === 'kept' ? wirePreview(scrubbed, scrubbed.byteLength) : undefined;
      const entry: IncomingBatchEntry = {
        m: message,
        files: attachments,
        verifiedFrom,
        allowCreate: true,
        replyAuthorVerified,
        plan,
        platformHosts: runtime.config.multiTenant ? platformHosts(runtime.config) : null,
        preview,
      };
      const targetsToWake = wakeTargets([plan]);
      try {
        const stored = await storeIncoming(runtime.db, entry, {
          policy: receivingPolicy(runtime.config),
          notice: storeNotice(runtime.inboxWake, wid, targetsToWake),
        });
        await runtime.inboxWake?.notify(wid, targetsToWake);
        await wakeWebhooks(runtime, stored.queued_count);
        log('info', { code: 'CLOUDFLARE_MESSAGE_INGESTED', workspaceId: wid, status, spam, bytes: scrubbed.byteLength, attachments: attachments.length });
        lastOutcome = { status: 'stored', workspaceId: wid, messageId: messageRowId, recipients: sortedRecipients };
        break;
      } catch (error) {
        if (error instanceof ModuleLoadError) throw error;
        if (attempt === 0 && databaseCodeOf(error) === '40001') continue;
        throw error;
      }
    }
  }

  return lastOutcome;
}

/**
 * Computes the hex HMAC-SHA256 signature over bridge metadata and the body's SHA-256 hex digest.
 * Signing input: UTF-8 `${timestamp}\n${envelopeFrom}\n${envelopeToHeader}\n${contentSha256}`.
 */
export function signCloudflareInboundHeaders(
  secret: string,
  timestamp: string,
  envelopeFrom: string,
  envelopeToHeader: string,
  contentSha256: string,
): string {
  const sig = createHmac('sha256', secret)
    .update(`${timestamp}\n${envelopeFrom}\n${envelopeToHeader}\n${contentSha256}`, 'utf8')
    .digest('hex');
  return `sha256=${sig}`;
}

/**
 * Computes the body SHA-256 digest and HMAC-SHA256 signature for the Cloudflare Email Routing bridge.
 */
export function signCloudflareInboundPayload(
  secret: string,
  timestamp: string,
  envelopeFrom: string,
  envelopeToHeader: string,
  raw: Uint8Array,
): { signature: string; contentSha256: string } {
  const contentSha256 = createHash('sha256').update(raw).digest('hex');
  return {
    signature: signCloudflareInboundHeaders(secret, timestamp, envelopeFrom, envelopeToHeader, contentSha256),
    contentSha256,
  };
}

/**
 * Verifies the timestamp replay window and HMAC-SHA256 signature over headers + body SHA-256
 * before buffering any request body bytes on `POST /v1/internal/cloudflare-inbound`.
 */
export function verifyCloudflareInboundHeaders(
  secret: string,
  timestampHeader: string | undefined,
  signatureHeader: string | undefined,
  contentSha256Header: string | undefined,
  envelopeFrom: string,
  toHeader: string | undefined,
  nowMs = Date.now(),
): { timestamp: string; contentSha256: string; recipients: string[] } {
  if (!timestampHeader || !signatureHeader) {
    throw new ApiError(401, 'CLOUDFLARE_INBOUND_SIGNATURE_REQUIRED', 'Supply X-Cloudflare-Inbound-Timestamp and X-Cloudflare-Inbound-Signature.');
  }
  const trimmedTs = timestampHeader.trim();
  const parsedSec = /^\d{9,13}$/.test(trimmedTs) ? Number(trimmedTs) : NaN;
  const tsMs = Number.isFinite(parsedSec)
    ? (trimmedTs.length <= 10 ? parsedSec * 1000 : parsedSec)
    : Date.parse(trimmedTs);
  if (!Number.isFinite(tsMs) || Math.abs(nowMs - tsMs) > CLOUDFLARE_INBOUND_SKEW_MS) {
    throw new ApiError(401, 'CLOUDFLARE_INBOUND_TIMESTAMP_EXPIRED', 'The inbound request timestamp is invalid or outside the 5-minute replay window.');
  }
  const providedHex = signatureHeader.trim().replace(/^sha256=/i, '').toLowerCase();
  const contentSha256 = (contentSha256Header ?? '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(providedHex) || !/^[0-9a-f]{64}$/.test(contentSha256)) {
    throw new ApiError(401, 'CLOUDFLARE_INBOUND_SIGNATURE_INVALID', 'The inbound HMAC-SHA256 signature or content digest is malformed.');
  }
  const expected = signCloudflareInboundHeaders(secret, trimmedTs, envelopeFrom, toHeader ?? '', contentSha256).slice('sha256='.length);
  if (!timingSafeEqual(Buffer.from(providedHex, 'hex'), Buffer.from(expected, 'hex'))) {
    throw new ApiError(401, 'CLOUDFLARE_INBOUND_SIGNATURE_INVALID', 'The inbound HMAC-SHA256 signature is invalid.');
  }
  const recipients = (toHeader ?? '').split(',').map(s => s.trim().toLowerCase()).filter(s => s.includes('@'));
  if (!recipients.length || recipients.length > 100) {
    throw new ApiError(422, 'CLOUDFLARE_INBOUND_RECIPIENT_REQUIRED', 'Supply 1 to 100 envelope recipient addresses in X-Cloudflare-Inbound-To.', 'to');
  }
  return { timestamp: trimmedTs, contentSha256, recipients };
}

/**
 * Verifies the buffered raw RFC 5322 bytes match the signed SHA-256 digest in constant time.
 */
export function verifyCloudflareInboundBody(raw: Uint8Array, expectedSha256: string): boolean {
  if (!/^[0-9a-f]{64}$/.test(expectedSha256)) return false;
  const actual = createHash('sha256').update(raw).digest();
  return timingSafeEqual(actual, Buffer.from(expectedSha256, 'hex'));
}
