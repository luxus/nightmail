import { Buffer } from 'node:buffer';
import PostalMime, { decodeWords } from 'postal-mime';
import type { Attachment, GetAccountCommandOutput, SESv2Client, SendEmailCommandInput, SendEmailCommandOutput } from '@aws-sdk/client-sesv2';
import { ApiError } from '../core/errors.js';
import type { CloudflareEmailBinding, Runtime } from '../core/types.js';

export const CLOUDFLARE_TRANSACTIONAL_ONLY_MESSAGE =
  'Cloudflare Email Sending supports transactional 1-to-1 email only; marketing and bulk campaign sends are disabled.';

export const cloudflareTransactionalOnlyError = (field?: string) =>
  new ApiError(422, 'CLOUDFLARE_TRANSACTIONAL_ONLY', CLOUDFLARE_TRANSACTIONAL_ONLY_MESSAGE, field);

export type CloudflareFailureClassification =
  | 'provider_throttled'
  | 'daily_quota_exhausted'
  | 'reject'
  | 'acceptance_unknown';

export class CloudflareEmailError extends Error {
  readonly classification: CloudflareFailureClassification;
  readonly errorCode: string;
  readonly diagnostics: Record<string, unknown>;

  constructor(
    classification: CloudflareFailureClassification,
    errorCode: string,
    message: string,
    diagnostics: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = 'CloudflareEmailError';
    this.classification = classification;
    this.errorCode = errorCode;
    this.diagnostics = diagnostics;
  }
}

export const isCloudflareEmailError = (error: unknown): error is CloudflareEmailError =>
  error instanceof CloudflareEmailError ||
  (Boolean(error) && typeof error === 'object' && (error as { name?: unknown }).name === 'CloudflareEmailError');

const CLOUDFLARE_API_BASE = 'https://api.cloudflare.com/client/v4';
const CLOUDFLARE_TIMEOUT_MS = 15_000;
const DEFAULT_CLOUDFLARE_RATE = 100;

// Platform-controlled and dedicated-field headers stripped before constructing Cloudflare `headers`.
// Cloudflare assigns Message-ID, Date, MIME-Version, DKIM-Signature, and Return-Path automatically.
const STRIPPED_HEADERS = new Set([
  'date',
  'message-id',
  'mime-version',
  'content-type',
  'content-transfer-encoding',
  'dkim-signature',
  'return-path',
  'received',
  'feedback-id',
  'tls-required',
  'tls-report-domain',
  'tls-report-submitter',
  'cfbl-address',
  'cfbl-feedback-id',
  'from',
  'to',
  'cc',
  'bcc',
  'subject',
  'reply-to',
]);

// Official non-X-* custom headers accepted by Cloudflare Email Sending.
const ALLOWED_NON_X_HEADERS = new Set([
  'in-reply-to',
  'references',
  'thread-index',
  'thread-topic',
  'list-unsubscribe',
  'list-unsubscribe-post',
  'list-id',
  'list-archive',
  'list-help',
  'list-owner',
  'list-post',
  'list-subscribe',
  'precedence',
  'auto-submitted',
  'content-language',
  'keywords',
  'comments',
  'importance',
  'priority',
  'sensitivity',
  'organization',
  'require-recipient-valid-since',
  'expires',
  'reply-by',
  'archived-at',
  'otp-token',
]);

const X_HEADER_PATTERN = /^X-[A-Za-z0-9\-_]+$/i;

const BINDING_THROTTLE_CODES = new Set([
  'E_RATE_LIMIT_EXCEEDED',
  'E_EMAIL_SENDING_NOT_READY',
]);

const BINDING_REJECT_CODES = new Set([
  'E_VALIDATION_ERROR',
  'E_FIELD_MISSING',
  'E_TOO_MANY_RECIPIENTS',
  'E_TOO_MANY_ATTACHMENTS',
  'E_SENDER_NOT_VERIFIED',
  'E_SENDER_DOMAIN_NOT_AVAILABLE',
  'E_SENDER_DOMAIN_NOT_CONFIGURED',
  'E_RECIPIENT_NOT_ALLOWED',
  'E_RECIPIENT_PLAN_RESTRICTED',
  'E_RECIPIENT_SUPPRESSED',
  'E_ACCOUNT_SUSPENDED',
  'E_CONTENT_TOO_LARGE',
  'E_DELIVERY_FAILED',
  'E_HEADER_NOT_ALLOWED',
  'E_HEADER_USE_API_FIELD',
  'E_HEADER_VALUE_INVALID',
  'E_HEADER_VALUE_TOO_LONG',
  'E_HEADER_NAME_INVALID',
  'E_HEADERS_TOO_LARGE',
  'E_HEADERS_TOO_MANY',
]);

const utf8 = new TextEncoder();

function redactText(runtime: Runtime, value: string): string {
  const token = runtime.config.cloudflare?.apiToken;
  return (token ? value.replaceAll(token, '[redacted credential]') : value)
    .replace(/https?:\/\/[^\s]+/gi, '[redacted URL]')
    .replace(/[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+/g, '[redacted email]')
    .replace(/\bBearer\s+\S+/gi, 'Bearer [redacted]')
    .replace(/[\r\n\t\x00-\x1f\x7f]/g, ' ')
    .trim()
    .slice(0, 500);
}

export function parseFormattedSender(formatted: string | undefined): { email: string; name?: string } {
  const raw = (formatted ?? '').trim();
  const angle = /^(.*)<([^<>]+)>\s*$/.exec(raw);
  if (!angle) return { email: raw };
  const email = angle[2]!.trim();
  let display = angle[1]!.trim();
  if (display.startsWith('"') && display.endsWith('"') && display.length >= 2) {
    display = display.slice(1, -1).replace(/\\(["\\])/g, '$1');
  }
  display = decodeWords(display).replace(/\s+/g, ' ').trim();
  return display ? { email, name: display } : { email };
}

export function filterCloudflareHeaders(
  headers: readonly { Name?: string; Value?: string }[] | undefined,
  mode: 'strict' | 'drop-unsupported' = 'strict',
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headers?.length) return out;
  const seenLower = new Map<string, { key: string; bytes: number; nonX: boolean }>();
  let nonXCount = 0;
  let totalBytes = 0;
  for (const item of headers) {
    const name = item.Name?.trim() ?? '';
    const value = item.Value ?? '';
    if (!name) continue;
    const lower = name.toLowerCase();
    if (STRIPPED_HEADERS.has(lower) || lower.startsWith('arc-')) continue;
    const isX = X_HEADER_PATTERN.test(name);
    if (!isX && !ALLOWED_NON_X_HEADERS.has(lower)) {
      if (mode === 'drop-unsupported') continue;
      throw new CloudflareEmailError('reject', 'E_HEADER_NOT_ALLOWED', `Header ${name} is not permitted by Cloudflare Email Sending.`, {
        providerCalled: false,
        header: name.slice(0, 100),
      });
    }
    const nameBytes = utf8.encode(name).length;
    const valueBytes = utf8.encode(value).length;
    if (nameBytes > 100) {
      throw new CloudflareEmailError('reject', 'E_HEADER_NAME_INVALID', 'Custom header name exceeds 100 bytes.', { providerCalled: false });
    }
    if (valueBytes > 2048 || /[\r\n\0]/.test(value)) {
      throw new CloudflareEmailError('reject', 'E_HEADER_VALUE_INVALID', 'Custom header value is invalid or exceeds 2048 bytes.', { providerCalled: false });
    }
    const prev = seenLower.get(lower);
    if (prev) {
      delete out[prev.key];
      totalBytes -= prev.bytes;
      if (prev.nonX) nonXCount--;
    }
    if (!isX && ++nonXCount > 20) {
      throw new CloudflareEmailError('reject', 'E_HEADERS_TOO_MANY', 'At most 20 non-X custom headers are allowed.', { providerCalled: false });
    }
    const entryBytes = nameBytes + valueBytes;
    totalBytes += entryBytes;
    if (totalBytes > 16 * 1024) {
      throw new CloudflareEmailError('reject', 'E_HEADERS_TOO_LARGE', 'Combined custom headers exceed 16 KiB.', { providerCalled: false });
    }
    seenLower.set(lower, { key: name, bytes: entryBytes, nonX: !isX });
    out[name] = value;
  }
  return out;
}

function normalizeContentId(value: string | undefined): string | undefined {
  const cleaned = value?.trim().replace(/^<|>$/g, '').trim();
  return cleaned || undefined;
}

function toBase64(data: Uint8Array | string | undefined): string {
  if (!data) return '';
  if (typeof data === 'string') return Buffer.from(data, 'utf8').toString('base64');
  return Buffer.from(data.buffer, data.byteOffset, data.byteLength).toString('base64');
}

function classifyBindingError(runtime: Runtime, error: unknown): CloudflareEmailError {
  if (isCloudflareEmailError(error)) return error;
  const code = typeof (error as { code?: unknown })?.code === 'string' ? (error as { code: string }).code : undefined;
  const name = typeof (error as { name?: unknown })?.name === 'string' ? (error as { name: string }).name : undefined;
  const rawMessage = error instanceof Error ? error.message : String(error ?? 'Cloudflare Email binding error');
  const safeMessage = redactText(runtime, rawMessage) || 'Cloudflare Email binding error';
  const diagnostics: Record<string, unknown> = {
    transport: 'workers_binding',
    ...(code ? { cfErrorCode: code } : {}),
    ...(safeMessage ? { providerMessage: safeMessage } : {}),
  };
  if (code === 'E_DAILY_LIMIT_EXCEEDED') {
    return new CloudflareEmailError('daily_quota_exhausted', 'CLOUDFLARE_DAILY_QUOTA_EXHAUSTED', safeMessage, diagnostics);
  }
  if (code && BINDING_THROTTLE_CODES.has(code)) {
    return new CloudflareEmailError('provider_throttled', 'CLOUDFLARE_THROTTLED', safeMessage, diagnostics);
  }
  if (error instanceof TypeError || name === 'TypeError') {
    return new CloudflareEmailError('reject', 'CLOUDFLARE_INVALID_MESSAGE', safeMessage, diagnostics);
  }
  if (code && BINDING_REJECT_CODES.has(code)) {
    return new CloudflareEmailError('reject', code, safeMessage, diagnostics);
  }
  return new CloudflareEmailError('acceptance_unknown', 'CLOUDFLARE_ACCEPTANCE_UNKNOWN', safeMessage, diagnostics);
}

type PreparedStructuredMail = {
  sender: { email: string; name?: string };
  to: string[];
  cc: string[];
  bcc: string[];
  replyTo: string[];
  subject: string;
  html?: string;
  text?: string;
  headers: Record<string, string>;
  attachments: Attachment[];
};

async function extractStructuredFromInput(input: SendEmailCommandInput): Promise<{ structured?: PreparedStructuredMail; rawBytes?: Uint8Array; sender: { email: string; name?: string }; to: string[]; cc: string[]; bcc: string[] }> {
  const sender = parseFormattedSender(input.FromEmailAddress);
  const to = [...(input.Destination?.ToAddresses ?? [])];
  const cc = [...(input.Destination?.CcAddresses ?? [])];
  const bcc = [...(input.Destination?.BccAddresses ?? [])];
  const replyTo = [...(input.ReplyToAddresses ?? [])];
  if (input.Content?.Simple) {
    const simple = input.Content.Simple;
    const headers = filterCloudflareHeaders(simple.Headers);
    return {
      sender,
      to,
      cc,
      bcc,
      structured: {
        sender,
        to,
        cc,
        bcc,
        replyTo,
        subject: simple.Subject?.Data ?? '',
        html: simple.Body?.Html?.Data,
        text: simple.Body?.Text?.Data,
        headers,
        attachments: simple.Attachments ?? [],
      },
    };
  }
  const rawData = input.Content?.Raw?.Data;
  const rawBytes = rawData instanceof Uint8Array ? rawData : rawData ? new Uint8Array(rawData as ArrayBufferLike) : new Uint8Array();
  return { sender, to, cc, bcc, rawBytes };
}

async function sendViaWorkersBinding(
  runtime: Runtime,
  binding: CloudflareEmailBinding,
  input: SendEmailCommandInput,
): Promise<SendEmailCommandOutput> {
  const extracted = await extractStructuredFromInput(input);
  let payload: Record<string, unknown>;
  if (extracted.structured) {
    const m = extracted.structured;
    const attachments = m.attachments.map(part => {
      const contentId = normalizeContentId(part.ContentId);
      const disposition = part.ContentDisposition === 'INLINE' && contentId ? ('inline' as const) : ('attachment' as const);
      return {
        content: toBase64(part.RawContent),
        filename: part.FileName ?? 'attachment',
        type: part.ContentType ?? 'application/octet-stream',
        disposition,
        ...(disposition === 'inline' && contentId ? { contentId } : {}),
      };
    });
    payload = {
      from: m.sender.name ? { email: m.sender.email, name: m.sender.name } : m.sender.email,
      ...(m.to.length ? { to: m.to } : {}),
      ...(m.cc.length ? { cc: m.cc } : {}),
      ...(m.bcc.length ? { bcc: m.bcc } : {}),
      ...(m.replyTo.length ? { replyTo: m.replyTo[0]! } : {}),
      subject: m.subject,
      ...(m.html !== undefined ? { html: m.html } : {}),
      ...(m.text !== undefined ? { text: m.text } : {}),
      ...(Object.keys(m.headers).length ? { headers: m.headers } : {}),
      ...(attachments.length ? { attachments } : {}),
    };
  } else {
    // Parse raw RFC 5322 MIME into structured Workers SendEmail fields so multi-recipient
    // and attachment messages work uniformly without requiring `cloudflare:email` in Node tests.
    const parsed = await PostalMime.parse(extracted.rawBytes ?? new Uint8Array());
    const parsedHeaders = filterCloudflareHeaders(
      parsed.headers.map(h => ({ Name: h.key, Value: h.value })),
      'drop-unsupported',
    );
    const parsedAttachments = (parsed.attachments ?? []).map(att => {
      const contentId = normalizeContentId(att.contentId);
      const disposition = att.disposition === 'inline' && contentId ? ('inline' as const) : ('attachment' as const);
      const bytes = att.content instanceof ArrayBuffer ? new Uint8Array(att.content) : typeof att.content === 'string' ? utf8.encode(att.content) : new Uint8Array(att.content);
      return {
        content: toBase64(bytes),
        filename: att.filename || 'attachment',
        type: att.mimeType || 'application/octet-stream',
        disposition,
        ...(disposition === 'inline' && contentId ? { contentId } : {}),
      };
    });
    const parsedReplyTo = (parsed.replyTo ?? []).map(r => r.address).filter((a): a is string => Boolean(a));
    const replyTo = input.ReplyToAddresses?.length ? input.ReplyToAddresses : parsedReplyTo;
    payload = {
      from: extracted.sender.name
        ? { email: extracted.sender.email, name: extracted.sender.name }
        : parsed.from?.name && parsed.from?.address
          ? { email: parsed.from.address, name: parsed.from.name }
          : extracted.sender.email || parsed.from?.address || '',
      ...(extracted.to.length ? { to: extracted.to } : {}),
      ...(extracted.cc.length ? { cc: extracted.cc } : {}),
      ...(extracted.bcc.length ? { bcc: extracted.bcc } : {}),
      ...(replyTo.length ? { replyTo: replyTo[0]! } : {}),
      subject: parsed.subject ?? '',
      ...(parsed.html ? { html: parsed.html } : {}),
      ...(parsed.text ? { text: parsed.text } : {}),
      ...(Object.keys(parsedHeaders).length ? { headers: parsedHeaders } : {}),
      ...(parsedAttachments.length ? { attachments: parsedAttachments } : {}),
    };
  }
  let result: { messageId?: unknown };
  try {
    result = await binding.send(payload);
  } catch (error) {
    throw classifyBindingError(runtime, error);
  }
  const messageId = typeof result?.messageId === 'string' ? result.messageId.trim() : '';
  if (!messageId) {
    throw new CloudflareEmailError(
      'acceptance_unknown',
      'CLOUDFLARE_ACCEPTANCE_UNKNOWN',
      'Cloudflare Email binding returned without a messageId.',
      { transport: 'workers_binding', reason: 'CLOUDFLARE_MESSAGE_ID_MISSING' },
    );
  }
  return { MessageId: messageId, $metadata: { httpStatusCode: 200 } };
}

type CloudflareRestEnvelope = {
  success?: boolean;
  errors?: { code?: number; message?: string }[];
  result?: {
    message_id?: string;
    delivered?: string[];
    permanent_bounces?: string[];
    queued?: string[];
    suppressed_recipients?: string[];
  };
};

async function sendViaRestApi(runtime: Runtime, input: SendEmailCommandInput): Promise<SendEmailCommandOutput> {
  const accountId = runtime.config.cloudflare?.accountId;
  const apiToken = runtime.config.cloudflare?.apiToken;
  if (!accountId || !apiToken) {
    throw new CloudflareEmailError(
      'provider_throttled',
      'CLOUDFLARE_CREDENTIALS_MISSING',
      'Set CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_EMAIL_API_TOKEN (or bind env.EMAIL on Workers) for MAIL_PROVIDER=cloudflare.',
      { providerCalled: false },
    );
  }
  const extracted = await extractStructuredFromInput(input);
  let endpoint: string;
  let body: Record<string, unknown>;
  if (extracted.structured) {
    const m = extracted.structured;
    const attachments = m.attachments.map(part => {
      const contentId = normalizeContentId(part.ContentId);
      const disposition = part.ContentDisposition === 'INLINE' && contentId ? ('inline' as const) : ('attachment' as const);
      return {
        content: toBase64(part.RawContent),
        filename: part.FileName ?? 'attachment',
        type: part.ContentType ?? 'application/octet-stream',
        disposition,
        ...(disposition === 'inline' && contentId ? { content_id: contentId } : {}),
      };
    });
    endpoint = `${CLOUDFLARE_API_BASE}/accounts/${accountId}/email/sending/send`;
    body = {
      from: m.sender.name ? { address: m.sender.email, name: m.sender.name } : m.sender.email,
      ...(m.to.length ? { to: m.to } : {}),
      ...(m.cc.length ? { cc: m.cc } : {}),
      ...(m.bcc.length ? { bcc: m.bcc } : {}),
      ...(m.replyTo.length ? { reply_to: m.replyTo.length === 1 ? m.replyTo[0]! : m.replyTo } : {}),
      subject: m.subject,
      ...(m.html !== undefined ? { html: m.html } : {}),
      ...(m.text !== undefined ? { text: m.text } : {}),
      ...(Object.keys(m.headers).length ? { headers: m.headers } : {}),
      ...(attachments.length ? { attachments } : {}),
    };
  } else {
    endpoint = `${CLOUDFLARE_API_BASE}/accounts/${accountId}/email/sending/send_raw`;
    body = {
      from: extracted.sender.email,
      recipients: [...extracted.to, ...extracted.cc, ...extracted.bcc],
      mime_message: new TextDecoder().decode(extracted.rawBytes ?? new Uint8Array()),
    };
  }

  let response: Response;
  try {
    response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${apiToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(CLOUDFLARE_TIMEOUT_MS),
    });
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error ?? 'Network failure');
    const safeMsg = redactText(runtime, msg) || 'Network failure';
    throw new CloudflareEmailError('acceptance_unknown', 'CLOUDFLARE_ACCEPTANCE_UNKNOWN', safeMsg, {
      transport: 'rest_api',
      reason: 'TRANSPORT_ERROR',
      providerMessage: safeMsg,
    });
  }

  const cfRay = response.headers.get('cf-ray') ?? undefined;
  const status = response.status;
  let rawText = '';
  try {
    rawText = await response.text();
  } catch (error) {
    const msg = error instanceof Error ? error.message : 'Failed reading Cloudflare response body';
    const safeMsg = redactText(runtime, msg) || 'Failed reading Cloudflare response body';
    throw new CloudflareEmailError('acceptance_unknown', 'CLOUDFLARE_ACCEPTANCE_UNKNOWN', safeMsg, {
      transport: 'rest_api',
      httpStatus: status,
      ...(cfRay ? { cfRay } : {}),
    });
  }

  let parsed: CloudflareRestEnvelope | null = null;
  if (rawText.trim()) {
    try {
      parsed = JSON.parse(rawText) as CloudflareRestEnvelope;
    } catch {
      parsed = null;
    }
  }
  const firstErr = parsed?.errors?.[0];
  const cfCode = typeof firstErr?.code === 'number' ? firstErr.code : undefined;
  const cfMessage = typeof firstErr?.message === 'string' ? firstErr.message : rawText.slice(0, 300);
  const safeMessage = redactText(runtime, cfMessage);
  const diagnostics: Record<string, unknown> = {
    transport: 'rest_api',
    httpStatus: status,
    ...(cfCode !== undefined ? { cfErrorCode: cfCode } : {}),
    ...(cfRay ? { cfRay } : {}),
    ...(safeMessage ? { providerMessage: safeMessage } : {}),
  };

  if (status >= 500 || status === 408 || status < 200 || (status >= 300 && status < 400)) {
    throw new CloudflareEmailError('acceptance_unknown', 'CLOUDFLARE_ACCEPTANCE_UNKNOWN', safeMessage || `Cloudflare HTTP ${status}`, diagnostics);
  }
  if (status === 429) {
    if (/daily\b.*\b(?:limit|quota)/i.test(cfMessage)) {
      throw new CloudflareEmailError('daily_quota_exhausted', 'CLOUDFLARE_DAILY_QUOTA_EXHAUSTED', safeMessage || 'Cloudflare daily limit exceeded', diagnostics);
    }
    throw new CloudflareEmailError('provider_throttled', 'CLOUDFLARE_THROTTLED', safeMessage || 'Cloudflare rate limit exceeded', diagnostics);
  }
  if (status === 401 || (status === 403 && (cfCode === 10000 || /authentication|unauthorized|invalid\s+.*token|expired\s+.*token/i.test(cfMessage)))) {
    throw new CloudflareEmailError('provider_throttled', 'CLOUDFLARE_CREDENTIALS_INVALID', safeMessage || 'Cloudflare API credentials are invalid or expired', diagnostics);
  }
  if (status === 409 && (cfCode === 10206 || /sending_not_ready|not ready|propagat/i.test(cfMessage))) {
    throw new CloudflareEmailError('provider_throttled', 'CLOUDFLARE_THROTTLED', safeMessage || 'Cloudflare Email Sending not ready yet', diagnostics);
  }
  if (status >= 400 && status < 500) {
    throw new CloudflareEmailError('reject', cfCode ? `CLOUDFLARE_${cfCode}` : 'CLOUDFLARE_REJECTED', safeMessage || `Cloudflare rejected message (${status})`, diagnostics);
  }
  if (!parsed || parsed.success === false) {
    throw new CloudflareEmailError('acceptance_unknown', 'CLOUDFLARE_ACCEPTANCE_UNKNOWN', 'Cloudflare returned a malformed or unsuccessful 2xx payload.', diagnostics);
  }
  const messageId = typeof parsed.result?.message_id === 'string' ? parsed.result.message_id.trim() : '';
  if (!messageId) {
    throw new CloudflareEmailError('acceptance_unknown', 'CLOUDFLARE_ACCEPTANCE_UNKNOWN', 'Cloudflare 2xx response omitted result.message_id.', {
      ...diagnostics,
      reason: 'CLOUDFLARE_MESSAGE_ID_MISSING',
    });
  }
  return { MessageId: messageId, $metadata: { httpStatusCode: status, requestId: cfRay } };
}

async function fetchCloudflareAccountQuota(runtime: Runtime): Promise<GetAccountCommandOutput> {
  const defaultRate = runtime.config.dispatch.targetRate ?? DEFAULT_CLOUDFLARE_RATE;
  const fallback = (): GetAccountCommandOutput => ({
    SendingEnabled: true,
    ProductionAccessEnabled: true,
    EnforcementStatus: 'HEALTHY',
    SendQuota: { MaxSendRate: defaultRate, Max24HourSend: -1, SentLast24Hours: 0 },
    PricingAttributes: { CurrentPlan: 'NONE' },
    $metadata: { httpStatusCode: 200 },
  });
  const accountId = runtime.config.cloudflare?.accountId;
  const apiToken = runtime.config.cloudflare?.apiToken;
  if (runtime.cloudflareEmail || !accountId || !apiToken) return fallback();
  try {
    const res = await fetch(`${CLOUDFLARE_API_BASE}/accounts/${accountId}/email/sending/limits`, {
      method: 'GET',
      headers: { authorization: `Bearer ${apiToken}` },
      signal: AbortSignal.timeout(5_000),
    });
    if (!res.ok) return fallback();
    const body = (await res.json()) as {
      success?: boolean;
      result?: {
        daily_limit?: number;
        daily_used?: number;
        sent_last_24h?: number;
        rate_limit?: number;
        per_second_limit?: number;
      };
    };
    if (!body?.success || !body.result) return fallback();
    const r = body.result;
    const maxRate = Number(r.rate_limit ?? r.per_second_limit ?? defaultRate);
    const maxDaily = typeof r.daily_limit === 'number' && r.daily_limit > 0 ? r.daily_limit : -1;
    const usedDaily = typeof (r.daily_used ?? r.sent_last_24h) === 'number' ? Number(r.daily_used ?? r.sent_last_24h) : 0;
    return {
      SendingEnabled: true,
      ProductionAccessEnabled: true,
      EnforcementStatus: 'HEALTHY',
      SendQuota: {
        MaxSendRate: Number.isFinite(maxRate) && maxRate > 0 ? maxRate : defaultRate,
        Max24HourSend: maxDaily,
        SentLast24Hours: usedDaily,
      },
      PricingAttributes: { CurrentPlan: 'NONE' },
      $metadata: { httpStatusCode: 200 },
    };
  } catch {
    return fallback();
  }
}

const clients = new WeakMap<Runtime, Map<string, SESv2Client>>();

export function cloudflareEmail(runtime: Runtime, region: string): SESv2Client {
  let regions = clients.get(runtime);
  if (!regions) {
    regions = new Map();
    clients.set(runtime, regions);
  }
  const existing = regions.get(region);
  if (existing) return existing;

  const client = {
    async send(command: { constructor?: { name?: string }; input?: unknown }) {
      const commandName = command?.constructor?.name ?? '';
      if (commandName === 'GetAccountCommand') {
        return fetchCloudflareAccountQuota(runtime);
      }
      if (commandName === 'SendBulkEmailCommand') {
        throw new CloudflareEmailError('reject', 'CLOUDFLARE_TRANSACTIONAL_ONLY', CLOUDFLARE_TRANSACTIONAL_ONLY_MESSAGE, {
          providerCalled: false,
        });
      }
      if (commandName === 'SendEmailCommand') {
        const input = (command.input ?? {}) as SendEmailCommandInput;
        if (runtime.cloudflareEmail) {
          return sendViaWorkersBinding(runtime, runtime.cloudflareEmail, input);
        }
        return sendViaRestApi(runtime, input);
      }
      throw new Error(`Unsupported Cloudflare Email transport command: ${commandName}`);
    },
  } as unknown as SESv2Client;

  regions.set(region, client);
  return client;
}
