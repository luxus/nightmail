import { timingSafeEqual } from 'node:crypto';
import { sql } from 'drizzle-orm';
import { addressParser, type Email } from 'postal-mime';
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
const utf8 = new TextEncoder();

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
 * Parses RFC 8601 Authentication-Results headers added by Cloudflare Email Routing (`mx.cloudflare.net`
 * or the top-most Authentication-Results field) into Nightmail's normalized SPF/DKIM/DMARC/spam/virus verdicts.
 */
export function parseAuthenticationResults(headers: readonly { key: string; value: string }[]): Verdicts {
  const authHeaders = headers.filter(h => h.key.toLowerCase() === 'authentication-results');
  const preferred = authHeaders.find(h => /\bmx\.cloudflare\.net\b/i.test(h.value)) ?? authHeaders[0];
  let spf: string | undefined;
  let dkim: string | undefined;
  let dmarc: string | undefined;
  let spamVerdict: string | undefined;
  let virusVerdict: string | undefined;
  if (preferred) {
    // Strip RFC 5322 parenthesized comments before matching method=result clauses.
    const cleaned = preferred.value.replace(/\([^()]*\)/g, ' ');
    for (const clause of cleaned.split(';').slice(1)) {
      const m = /\b(spf|dkim|dmarc|spam|virus)\s*=\s*([a-z0-9_-]+)/i.exec(clause);
      if (!m) continue;
      const method = m[1]!.toLowerCase(), mapped = mapAuthToken(m[2]);
      if (method === 'spf' && !spf) spf = mapped;
      else if (method === 'dkim' && !dkim) dkim = mapped;
      else if (method === 'dmarc') {
        // An explicit dmarc=none is GRAY (no published DMARC policy), distinct from FAIL.
        if (!dmarc) dmarc = mapped;
      } else if (method === 'spam' && !spamVerdict) spamVerdict = mapped;
      else if (method === 'virus' && !virusVerdict) virusVerdict = mapped;
    }
  }
  const spamFlag = headers.find(h => h.key.toLowerCase() === 'x-spam-flag')?.value.trim().toLowerCase();
  const cfSpam = headers.find(h => h.key.toLowerCase() === 'x-cloudflare-spam')?.value.trim().toLowerCase();
  const spam = spamVerdict === 'FAIL' || spamFlag === 'yes' || spamFlag === 'true' || cfSpam === 'fail' ? 'FAIL' : 'PASS';
  const virus = virusVerdict === 'FAIL' ? 'FAIL' : 'PASS';
  return {
    spf: spf ?? 'GRAY',
    dkim: dkim ?? 'GRAY',
    dmarc: dmarc ?? 'GRAY',
    spam,
    virus,
  };
}

function cloudflareAuthenticatedFrom(email: Email | null, address: string, envelopeFrom: string | null, verdicts: Verdicts): { verifiedFrom: boolean; replyAuthorVerified: boolean } {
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
  const replyAuthorVerified = verdicts.dmarc === 'PASS' || spfAligned || dkimAligned;
  if (email.headers.filter(h => h.key === 'date').length !== 1) {
    return { verifiedFrom: false, replyAuthorVerified };
  }
  const dmarcPass = verdicts.dmarc === 'PASS';
  if (dmarcPass && spfAligned) return { verifiedFrom: true, replyAuthorVerified };
  if (dkimAligned && dkimHeaders.length === 1) {
    const tags = dkimHeaders[0]!.split(';').map(t => t.trim());
    const signed = tags.find(t => /^h\s*=/i.test(t));
    const names = signed ? /^h[ \t]*=[ \t]*(.+)$/i.exec(signed)?.[1]?.toLowerCase().split(':').map(n => n.trim()) : null;
    if (names?.includes('from') && names.includes('date')) return { verifiedFrom: true, replyAuthorVerified };
  }
  return { verifiedFrom: false, replyAuthorVerified };
}

const cap = (value: string | undefined | null) =>
  value && value.length > BODY_LIMIT ? { value: value.slice(0, BODY_LIMIT), truncated: true } : { value: value ?? null, truncated: false };

function isAutomatedMessage(email: Email | null, fromAddress: string): boolean {
  if (/^(?:mailer-daemon|postmaster)@/i.test(fromAddress)) return true;
  if (!email) return false;
  const get = (k: string) => email.headers.find(h => h.key === k)?.value.trim().toLowerCase() ?? '';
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
  const normalized = [...new Set(recipients.map(r => r.trim().toLowerCase()).filter(r => r.includes('@')))];
  if (!normalized.length) return [];
  const hosts = [...new Set(normalized.map(r => r.split('@')[1]!).filter(Boolean))];
  if (!runtime.config.multiTenant) {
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
  const { rows } = await runtime.db.execute<{ workspace_id: string; host: string; region: string }>(sql`
    SELECT workspace_id, coalesce(receiving_host, name) AS host, region
    FROM mailbox_domains
    WHERE coalesce(receiving_host, name) = ANY(${sql.param(hosts)}::text[])
      AND status = 'active'`);
  const byWorkspace = new Map<string, { region: string; hosts: Set<string> }>();
  for (const row of rows) {
    const entry = byWorkspace.get(row.workspace_id) ?? { region: row.region, hosts: new Set<string>() };
    entry.hosts.add(row.host);
    byWorkspace.set(row.workspace_id, entry);
  }
  const out: WorkspaceMatch[] = [];
  for (const [workspaceId, info] of byWorkspace) {
    const wsRecipients = normalized.filter(r => info.hosts.has(r.split('@')[1]!));
    if (wsRecipients.length) out.push({ workspaceId, region: info.region, recipients: wsRecipients });
  }
  return out;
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

  // Scrub top-level Bcc / Resent-Bcc headers before storing raw MIME or parsing headers.
  const scrubbed = stripBlindRecipients(input.raw);
  const large = scrubbed.byteLength > PARSE_LIMIT;
  const email = large ? null : await parseInboundMime(scrubbed);
  const rawHeaders = email?.headers ?? [];
  const verdicts = parseAuthenticationResults(rawHeaders);
  if (verdicts.virus === 'FAIL') {
    return { status: 'rejected', workspaceId: targets[0]!.workspaceId, messageId: null, recipients, rejectReason: 'Message rejected by virus policy.' };
  }

  const receivedAt = input.receivedAt && Number.isFinite(Date.parse(input.receivedAt))
    ? new Date(input.receivedAt).toISOString()
    : new Date().toISOString();
  const envelopeFrom = input.envelopeFrom ? input.envelopeFrom.trim().toLowerCase() : null;
  const fallbackFrom = envelopeFrom && envelopeFrom.includes('@') ? envelopeFrom : '';
  const parsedFrom = flatten(email?.from)[0] ?? (fallbackFrom ? flatten(addressParser(fallbackFrom))[0] : undefined) ?? { name: null, address: fallbackFrom };

  let lastOutcome: CloudflareInboundOutcome = { status: 'unmatched', workspaceId: null, messageId: null, recipients };

  for (const target of targets) {
    const wid = target.workspaceId;
    const rawHash = hex(await crypto.subtle.digest('SHA-256', Buffer.concat([
      Buffer.from(`${wid}\n${target.recipients.join(',')}\n`, 'utf8'),
      Buffer.from(scrubbed.buffer, scrubbed.byteOffset, scrubbed.byteLength),
    ])));
    const sesMessageId = `cf-${rawHash.slice(0, 40)}`;
    const messageRowId = `msg_${(await digest(`${wid}:${sesMessageId}`)).slice(0, 32)}`;
    const bucket = boundMailBucket(runtime) ?? 'local:';
    const objects = mailObjectsFor(runtime, wid, bucket);

    // Retry once on 40001 if inbox ownership or retention changed mid-flight.
    for (let attempt = 0; attempt < 2; attempt++) {
      const routeInfo = await loadWorkspaceRouting(runtime, wid, target.recipients);
      const spam = verdicts.spam !== 'PASS';
      if (spam && routeInfo.spamPolicy === 'quarantine') {
        await runtime.db.insert(mailReceipts).values({
          workspaceId: wid, sesMessageId, region: target.region, bucket, objectKey: `quarantine/${sesMessageId}`,
          recipients: target.recipients, notification: { provider: 'cloudflare', envelopeFrom }, status: 'failed', error: 'MAILBOX_SPAM_QUARANTINED', processedAt: new Date().toISOString(),
        }).onConflictDoNothing();
        lastOutcome = { status: 'dropped', workspaceId: wid, messageId: null, recipients: target.recipients };
        break;
      }
      if (routeInfo.delivery?.drop) {
        await runtime.db.insert(mailReceipts).values({
          workspaceId: wid, sesMessageId, region: target.region, bucket, objectKey: `dropped/${sesMessageId}`,
          recipients: target.recipients, notification: { provider: 'cloudflare', envelopeFrom }, status: 'processed', error: 'EPHEMERAL_RETIRED', processedAt: new Date().toISOString(),
        }).onConflictDoNothing();
        lastOutcome = { status: 'dropped', workspaceId: wid, messageId: null, recipients: target.recipients };
        break;
      }

      let plan = routeInfo.routing ? matchRouting(routeInfo.routing, target.recipients, spam, verdicts.dmarc ?? '', receivedAt) : null;
      if (plan?.recipients.length && !plan.grants?.length && plan.recipients.every(r => r.dropped)) {
        await runtime.db.insert(mailReceipts).values({
          workspaceId: wid, sesMessageId, region: target.region, bucket, objectKey: `dropped/${sesMessageId}`,
          recipients: target.recipients, notification: { provider: 'cloudflare', envelopeFrom }, status: 'processed', processedAt: new Date().toISOString(),
        }).onConflictDoNothing();
        lastOutcome = { status: 'dropped', workspaceId: wid, messageId: null, recipients: target.recipients };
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
        recipients: target.recipients,
        notification: { provider: 'cloudflare', envelopeFrom, receivedAt },
        status: 'pending',
      }).onConflictDoNothing();

      const { rows: [existingReceipt] } = await runtime.db.execute<{ status: string }>(sql`
        SELECT status FROM mail_receipts WHERE workspace_id = ${wid} AND ses_message_id = ${sesMessageId}`);
      if (existingReceipt && existingReceipt.status !== 'pending') {
        lastOutcome = { status: existingReceipt.status === 'processed' ? 'stored' : 'dropped', workspaceId: wid, messageId: messageRowId, recipients: target.recipients };
        break;
      }

      // Upload scrubbed raw MIME and parsed attachments to R2 or local object store.
      await objects.put(rawKey, scrubbed, 'message/rfc822');

      const skipAttachments = (email?.attachments.length ?? 0) > MAX_ATTACHMENTS;
      const parts = skipAttachments ? [] : email?.attachments ?? [];
      const batch = parts.length ? await digest(JSON.stringify([messageRowId, receivedAt, target.recipients, bucket])) : null;
      const attachments: (typeof mailAttachments.$inferInsert)[] = [];
      if (parts.length && batch) {
        const ids = await Promise.all(parts.map(async (_, i) => `matt_${(await digest(`${messageRowId}:${i}`)).slice(0, 32)}`));
        const keys = ids.map(attId => mailKey(wid, lifecycle, prefixInbox, messageRowId, { batch, id: attId }));
        await runtime.db.execute(sql`INSERT INTO mail_candidate_uploads(batch,workspace_id,ses_message_id,bucket,region,message_id,keys)
          VALUES(${batch},${wid},${sesMessageId},${bucket},${target.region},${messageRowId},ARRAY(SELECT jsonb_array_elements_text(${JSON.stringify(keys)}::jsonb)))
          ON CONFLICT(batch) DO UPDATE SET check_at=now()+interval '1 hour'`);
        for (const [index, part] of parts.entries()) {
          const bytes = part.content instanceof ArrayBuffer
            ? new Uint8Array(part.content)
            : typeof part.content === 'string'
              ? utf8.encode(part.content)
              : new Uint8Array(part.content.buffer, part.content.byteOffset, part.content.byteLength);
          const contentType = /^[\w.+-]+\/[\w.+-]+$/.test(part.mimeType) ? part.mimeType : 'application/octet-stream';
          const key = keys[index]!;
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
      const refs = messageIdListCounted(email?.references);
      const text = cap(email?.text), html = cap(email?.html);
      const sentMs = email?.date ? Date.parse(email.date) : NaN;
      const sentAt = sentMs >= -62135596800000 && sentMs <= 253402300799999 ? new Date(sentMs).toISOString() : null;
      const toList = flatten(email?.to), ccList = flatten(email?.cc), replyToList = flatten(email?.replyTo);
      const msgVerdicts: Verdicts = { ...verdicts };
      if (toList.length > INBOUND_ADDRESS_STORE_LIMIT) msgVerdicts.toCount = toList.length;
      if (ccList.length > INBOUND_ADDRESS_STORE_LIMIT) msgVerdicts.ccCount = ccList.length;
      if (replyToList.length > INBOUND_ADDRESS_STORE_LIMIT) msgVerdicts.replyToCount = replyToList.length;
      if (refs.count > INBOUND_ADDRESS_STORE_LIMIT) msgVerdicts.referencesCount = refs.count;

      const { verifiedFrom, replyAuthorVerified } = cloudflareAuthenticatedFrom(email, parsedFrom.address, envelopeFrom, msgVerdicts);
      const message: Incoming = {
        id: messageRowId,
        workspaceId: wid,
        direction: 'inbound',
        region: target.region,
        sesMessageId,
        messageId: normalizeMessageId(email?.messageId),
        inReplyTo: normalizeMessageId(email?.inReplyTo),
        references: refs.items,
        subject: (email?.subject ?? '').slice(0, 998),
        fromAddress: parsedFrom.address,
        fromName: parsedFrom.name,
        to: toList.slice(0, INBOUND_ADDRESS_STORE_LIMIT),
        cc: ccList.slice(0, INBOUND_ADDRESS_STORE_LIMIT),
        bcc: [],
        replyTo: replyToList.slice(0, INBOUND_ADDRESS_STORE_LIMIT),
        envelopeFrom,
        envelopeTo: target.recipients,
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
        automated: isAutomatedMessage(email, parsedFrom.address),
        status,
      };
      msgVerdicts.forwardEligible = forwardEligibility(message, email?.headers.map(h => h.key) ?? []);

      if (routeInfo.routing) Object.assign(msgVerdicts, { ritualVerified: replyAuthorVerified });
      if (routeInfo.routing?.programs) {
        const { ritualPipeline, projectEmail } = await import('../../rituals/pipeline.js');
        const evaluated = await ritualPipeline(runtime, wid, routeInfo.routing, projectEmail(message, attachments, replyAuthorVerified), undefined, false, receivedAt);
        plan = evaluated.plan;
        Object.assign(msgVerdicts, { ritualScores: evaluated.answers }, evaluated.omenCalls ? { omenCalls: evaluated.omenCalls } : {}, evaluated.acted.length ? { ritualsActed: evaluated.acted } : {});
      }
      if (lifecycle !== 'kept' && keptByPlan(plan)) {
        lifecycle = 'kept';
        rawKey = mailKey(wid, 'kept', null, messageRowId);
        await objects.put(rawKey, scrubbed, 'message/rfc822');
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
        await runtime.db.execute(sql`UPDATE mail_receipts SET committed_at = coalesce(committed_at, now()) WHERE workspace_id = ${wid} AND ses_message_id = ${sesMessageId}`);
        await runtime.inboxWake?.notify(wid, targetsToWake);
        await wakeWebhooks(runtime, stored.queued_count);
        log('info', { code: 'CLOUDFLARE_MESSAGE_INGESTED', workspaceId: wid, status, spam, bytes: scrubbed.byteLength, attachments: attachments.length });
        lastOutcome = { status: 'stored', workspaceId: wid, messageId: messageRowId, recipients: target.recipients };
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
 * Computes the hex HMAC-SHA256 signature for the Cloudflare Email Routing -> self-hosted Nightmail bridge.
 * Signing input: UTF-8 `${timestamp}\n${envelopeFrom}\n${envelopeToHeader}\n` concatenated with the raw RFC 5322 bytes.
 */
export async function signCloudflareInboundPayload(
  secret: string,
  timestamp: string,
  envelopeFrom: string,
  envelopeToHeader: string,
  raw: Uint8Array,
): Promise<string> {
  const key = await crypto.subtle.importKey('raw', utf8.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const prefix = utf8.encode(`${timestamp}\n${envelopeFrom}\n${envelopeToHeader}\n`);
  const payload = new Uint8Array(prefix.byteLength + raw.byteLength);
  payload.set(prefix, 0);
  payload.set(raw, prefix.byteLength);
  const sig = await crypto.subtle.sign('HMAC', key, payload);
  return `sha256=${hex(sig)}`;
}

/**
 * Verifies the timestamp window and HMAC-SHA256 signature on `POST /v1/internal/cloudflare-inbound`.
 */
export async function verifyCloudflareInboundSignature(
  secret: string,
  timestampHeader: string | undefined,
  signatureHeader: string | undefined,
  envelopeFrom: string,
  envelopeToHeader: string,
  raw: Uint8Array,
  nowMs = Date.now(),
): Promise<boolean> {
  if (!timestampHeader || !signatureHeader) return false;
  const trimmedTs = timestampHeader.trim();
  const parsedSec = /^\d{9,13}$/.test(trimmedTs) ? Number(trimmedTs) : NaN;
  const tsMs = Number.isFinite(parsedSec)
    ? (trimmedTs.length <= 10 ? parsedSec * 1000 : parsedSec)
    : Date.parse(trimmedTs);
  if (!Number.isFinite(tsMs) || Math.abs(nowMs - tsMs) > CLOUDFLARE_INBOUND_SKEW_MS) return false;

  const providedHex = signatureHeader.trim().replace(/^sha256=/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(providedHex)) return false;

  const expected = (await signCloudflareInboundPayload(secret, trimmedTs, envelopeFrom, envelopeToHeader, raw)).slice('sha256='.length);
  return timingSafeEqual(Buffer.from(providedHex, 'hex'), Buffer.from(expected, 'hex'));
}

/**
 * Validates headers before buffering up to 40 MiB of raw MIME on `POST /v1/internal/cloudflare-inbound`.
 */
export function precheckCloudflareInboundHeaders(
  timestampHeader: string | undefined,
  signatureHeader: string | undefined,
  toHeader: string | undefined,
  nowMs = Date.now(),
): { timestamp: string; signature: string; recipients: string[] } {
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
  const cleanSig = signatureHeader.trim().replace(/^sha256=/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleanSig)) {
    throw new ApiError(401, 'CLOUDFLARE_INBOUND_SIGNATURE_INVALID', 'The inbound HMAC-SHA256 signature is malformed.');
  }
  const recipients = (toHeader ?? '').split(',').map(s => s.trim().toLowerCase()).filter(s => s.includes('@'));
  if (!recipients.length || recipients.length > 100) {
    throw new ApiError(422, 'CLOUDFLARE_INBOUND_RECIPIENT_REQUIRED', 'Supply 1 to 100 envelope recipient addresses in X-Cloudflare-Inbound-To.', 'to');
  }
  return { timestamp: trimmedTs, signature: signatureHeader.trim(), recipients };
}
