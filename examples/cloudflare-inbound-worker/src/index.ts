export interface Env {
  NIGHTMAIL_BASE_URL: string;
  CLOUDFLARE_INBOUND_SECRET: string;
}

const utf8 = new TextEncoder();
const MAX_INBOUND_BYTES = 40 * 1024 * 1024;

function hex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer), b => b.toString(16).padStart(2, '0')).join('');
}

async function readBoundedStream(body: ReadableStream<Uint8Array>, maxBytes: number): Promise<Uint8Array<ArrayBuffer> | null> {
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        void reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  if (chunks.length === 0) return new Uint8Array(0);
  if (chunks.length === 1 && chunks[0]!.buffer instanceof ArrayBuffer) return chunks[0] as Uint8Array<ArrayBuffer>;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function signInboundHeaders(
  secret: string,
  timestamp: string,
  from: string,
  to: string,
  contentSha256: string,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    utf8.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signingInput = utf8.encode(`${timestamp}\n${from}\n${to}\n${contentSha256}`);
  return `sha256=${hex(await crypto.subtle.sign('HMAC', key, signingInput))}`;
}

export default {
  async email(message: ForwardableEmailMessage, env: Env): Promise<void> {
    if (!env.CLOUDFLARE_INBOUND_SECRET || env.CLOUDFLARE_INBOUND_SECRET.length < 32) {
      throw new Error('CLOUDFLARE_INBOUND_SECRET must be configured as a Worker secret (>= 32 chars).');
    }
    if (message.rawSize && message.rawSize > MAX_INBOUND_BYTES) {
      message.setReject('Message exceeds Nightmail 40 MiB size limit.');
      return;
    }
    // ForwardableEmailMessage.raw is a single-use ReadableStream; read once with a strict 40 MiB cap.
    const raw = await readBoundedStream(message.raw, MAX_INBOUND_BYTES);
    if (!raw) {
      message.setReject('Message exceeds Nightmail 40 MiB size limit.');
      return;
    }
    const contentSha256 = hex(await crypto.subtle.digest('SHA-256', raw));
    const timestamp = String(Math.floor(Date.now() / 1000));
    const from = message.from ?? '';
    const to = message.to ?? '';
    const signature = await signInboundHeaders(env.CLOUDFLARE_INBOUND_SECRET, timestamp, from, to, contentSha256);
    const endpoint = new URL('/v1/internal/cloudflare-inbound', env.NIGHTMAIL_BASE_URL).toString();

    const response = await fetch(endpoint, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'message/rfc822',
        'x-cloudflare-inbound-timestamp': timestamp,
        'x-cloudflare-inbound-from': from,
        'x-cloudflare-inbound-to': to,
        'x-cloudflare-inbound-content-sha256': contentSha256,
        'x-cloudflare-inbound-signature': signature,
      },
      body: raw,
    });

    if (response.status === 413 || response.status === 422) {
      const body = await response.json().catch(() => null) as { error?: { message?: string } } | null;
      message.setReject(body?.error?.message ?? 'Message rejected by Nightmail policy.');
      return;
    }
    if (!response.ok) {
      // Throw on 401/429/5xx so Cloudflare Email Routing retries transient failures instead of dropping mail.
      throw new Error(`Nightmail inbound bridge returned HTTP ${response.status}`);
    }
  },
};
