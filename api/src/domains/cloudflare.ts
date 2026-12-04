import { and, eq, isNull, sql } from 'drizzle-orm';
import { productName } from '../brand.js';
import { id } from '../core/http.js';
import type { DbExecutor, Runtime } from '../core/types.js';
import { mailboxDomains, mailboxRegions, type MxReport } from '../db/mailbox.js';
import { boundMailBucket } from '../mailbox/objects.js';
import { saveMailboxMx } from '../mailbox/setup.js';
import { dmarcView, localDmarc } from './dmarc.js';
import type { DomainRef, Readiness } from './hosted.js';
import { dns, dohQuery, fqdn, txtText } from './public-dns.js';

const CLOUDFLARE_API_BASE = 'https://api.cloudflare.com/client/v4';
const DEFAULT_CF_MX_HOST = 'route1.mx.cloudflare.net';

const KNOWN_MX_PROVIDERS: [RegExp, string][] = [
  [/(?:^|\.)mx\.cloudflare\.net$/, 'Cloudflare Email Routing'],
  [/^inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$/, 'Amazon SES'],
  [/(?:^|\.)(?:aspmx\.l\.google\.com|googlemail\.com|google\.com|smtp\.google\.com)$/, 'Google Workspace'],
  [/\.mail\.protection\.outlook\.com$/, 'Microsoft 365'],
  [/(?:^|\.)zoho(?:mail)?\.(?:com|eu|in|com\.au|jp|com\.cn)$/, 'Zoho Mail'],
  [/(?:^|\.)(?:protonmail\.ch|proton\.me)$/, 'Proton Mail'],
  [/(?:^|\.)messagingengine\.com$/, 'Fastmail'],
  [/(?:^|\.)mail\.icloud\.com$/, 'iCloud Mail'],
  [/(?:^|\.)mailgun\.org$/, 'Mailgun'],
  [/(?:^|\.)sendgrid\.net$/, 'SendGrid'],
  [/(?:^|\.)postmarkapp\.com$/, 'Postmark'],
];

export const isSelfHostedCloudflare = (runtime: Pick<Runtime, 'config'>) =>
  !runtime.config.multiTenant && runtime.config.mailProvider === 'cloudflare';

/** An SPF record (`v=spf1 …`) passes mail Cloudflare Email Sending sends when it includes `_spf.mx.cloudflare.net`. */
export const spfIncludesCloudflare = (record: string) =>
  record.split(/\s+/).slice(1).some(term => /^\+?include:_spf\.mx\.cloudflare\.net$/i.test(term));

export const isCloudflareRoutingMxHost = (host: string) =>
  /(?:^|\.)mx\.cloudflare\.net$/i.test(fqdn(host));

export const expectedCloudflareMx = (domain: string): MxReport['expected'] => ({
  type: 'MX',
  name: domain,
  value: DEFAULT_CF_MX_HOST,
  priority: 10,
});

const mxProviderOf = (host: string) =>
  KNOWN_MX_PROVIDERS.find(([pattern]) => pattern.test(host))?.[1] ?? null;

const isValidDkimTxt = (value: string) =>
  /(?:^|;)\s*p\s*=\s*[A-Za-z0-9+/=]{16,}/i.test(value) && !/(?:^|;)\s*p\s*=\s*(?:;|$)/.test(value);

/**
 * Ensures a `mailbox_regions` row exists for the workspace/region using R2 (`r2:<bucket>`) or `local:` object storage,
 * allowing outbound mailbox threads and replies (`sendFromMailbox`) to operate without an AWS S3 bucket.
 */
export async function ensureCloudflareMailboxRegion(
  runtime: Pick<Runtime, 'mailR2' | 'db'>,
  workspaceId: string,
  region: string,
  db: DbExecutor = runtime.db,
): Promise<string> {
  const bucket = boundMailBucket(runtime as Runtime) ?? 'local:';
  const now = new Date().toISOString();
  await db.insert(mailboxRegions).values({
    workspaceId,
    region,
    bucket,
    lastReconciledAt: now,
    updatedAt: now,
  }).onConflictDoUpdate({
    target: [mailboxRegions.workspaceId, mailboxRegions.region],
    set: {
      bucket: sql`coalesce(${mailboxRegions.bucket}, ${bucket})`,
      updatedAt: now,
    },
  });
  return bucket;
}

/**
 * Reads public MX/CNAME records over DNS-over-HTTPS and checks readiness for Cloudflare Email Routing (`*.mx.cloudflare.net`).
 */
export async function checkCloudflareMx(domain: string, signal?: AbortSignal): Promise<MxReport> {
  const target = fqdn(domain);
  const expected = expectedCloudflareMx(target);
  const checkedAt = new Date().toISOString();
  let response: Awaited<ReturnType<typeof dohQuery>>;
  try {
    response = await dohQuery(target, 'MX', signal ?? AbortSignal.timeout(5000));
  } catch {
    return { expected, state: 'error', records: [], providers: [], message: 'DNS lookup failed. Retry the check.', checkedAt };
  }
  const answers = response.Answer.filter(rr => fqdn(rr.name) === target);
  const cname = answers.find(rr => rr.type === 5);
  if (cname) {
    const cnameTarget = fqdn(cname.data.trim());
    return {
      expected,
      state: 'cname',
      records: [],
      providers: [],
      target: cnameTarget,
      message: `${target} is a CNAME to ${cnameTarget}, so it can’t also have an MX record (RFC 1034). Use a subdomain for inbound mail.`,
      checkedAt,
    };
  }
  const records = answers
    .filter(rr => response.Status === 0 && rr.type === 15)
    .map(rr => {
      const [priority, rawHost = ''] = rr.data.trim().split(/\s+/);
      const host = fqdn(rawHost);
      return { priority: Number(priority) || 0, host, provider: mxProviderOf(host) };
    })
    .sort((a, b) => a.priority - b.priority);
  const providers = [...new Set(records.map(r => r.provider ?? r.host).filter(Boolean))];
  if (!records.length) {
    return {
      expected,
      state: 'missing',
      records,
      providers,
      message: `No MX record yet. Run \`wrangler email routing enable ${target}\` or add Cloudflare Email Routing MX records to start receiving.`,
      checkedAt,
    };
  }
  if (records.length === 1 && !records[0]!.host) {
    return {
      expected,
      state: 'null_mx',
      records,
      providers,
      message: `${target} publishes a null MX, which refuses incoming mail. Enable Cloudflare Email Routing on ${target}.`,
      checkedAt,
    };
  }
  const cfRecords = records.filter(r => isCloudflareRoutingMxHost(r.host));
  if (cfRecords.length === records.length) {
    return {
      expected: { type: 'MX', name: target, value: cfRecords[0]!.host, priority: cfRecords[0]!.priority },
      state: 'active',
      records,
      providers,
      message: 'MX points to Cloudflare Email Routing. Mail is being received.',
      checkedAt,
    };
  }
  if (cfRecords.length > 0) {
    const others = records.filter(r => !isCloudflareRoutingMxHost(r.host));
    const bestCf = Math.min(...cfRecords.map(r => r.priority));
    const split = others.some(r => r.priority <= bestCf);
    const otherNames = [...new Set(others.map(r => r.provider ?? r.host))];
    return {
      expected: { type: 'MX', name: target, value: cfRecords[0]!.host, priority: cfRecords[0]!.priority },
      state: 'mixed',
      records,
      providers,
      ...(split ? { split: true } : {}),
      message: split
        ? `Mail is split between Cloudflare Email Routing and ${otherNames.join(', ')}.`
        : `${otherNames.join(', ')} is configured as a backup MX behind Cloudflare Email Routing.`,
      checkedAt,
    };
  }
  const split = records.length > 1;
  return {
    expected,
    state: 'conflict',
    records,
    providers,
    ...(split ? { split: true } : {}),
    message: `${providers.join(', ')} currently receives mail for ${target}${split ? ` through ${records.length} MX records` : ''}. Changing MX moves its mail to Cloudflare Email Routing.`,
    checkedAt,
  };
}

type CloudflareApiDomainStatus = {
  verified: boolean;
  dkimName?: string;
  dkimValue?: string;
};

async function fetchCloudflareSendingStatus(
  runtime: Runtime,
  domain: string,
  signal: AbortSignal,
): Promise<CloudflareApiDomainStatus | null> {
  const accountId = runtime.config.cloudflare?.accountId;
  const apiToken = runtime.config.cloudflare?.apiToken;
  if (!accountId || !apiToken) return null;
  try {
    const res = await fetch(
      `${CLOUDFLARE_API_BASE}/accounts/${encodeURIComponent(accountId)}/email/sending/subdomains`,
      {
        method: 'GET',
        headers: {
          authorization: `Bearer ${apiToken}`,
          accept: 'application/json',
        },
        signal,
      },
    );
    if (!res.ok) {
      await res.body?.cancel();
      return null;
    }
    const parsed = await res.json().catch(() => null) as {
      success?: boolean;
      result?: unknown;
    } | null;
    if (!parsed?.success) return null;
    const items = Array.isArray(parsed.result)
      ? parsed.result
      : parsed.result && typeof parsed.result === 'object' && Array.isArray((parsed.result as { subdomains?: unknown }).subdomains)
        ? (parsed.result as { subdomains: unknown[] }).subdomains
        : [];
    const target = fqdn(domain);
    const match = items.find((item): item is Record<string, unknown> => {
      if (!item || typeof item !== 'object') return false;
      const rec = item as Record<string, unknown>;
      const candidate = typeof rec.name === 'string' ? fqdn(rec.name) : typeof rec.domain === 'string' ? fqdn(rec.domain) : '';
      return candidate === target;
    });
    if (!match) return null;
    const statusText = typeof match.status === 'string' ? match.status.toLowerCase() : '';
    const verified = match.enabled === true || statusText === 'active' || statusText === 'verified' || statusText === 'ready';
    let dkimName: string | undefined;
    let dkimValue: string | undefined;
    if (Array.isArray(match.dns_records)) {
      for (const rr of match.dns_records) {
        if (!rr || typeof rr !== 'object') continue;
        const r = rr as Record<string, unknown>;
        const rName = typeof r.name === 'string' ? fqdn(r.name) : '';
        const rContent = typeof r.content === 'string' ? r.content : typeof r.value === 'string' ? r.value : '';
        if (rName.includes('._domainkey.') && rContent) {
          dkimName = rName;
          dkimValue = rContent;
          break;
        }
      }
    }
    return { verified, dkimName, dkimValue };
  } catch {
    return null;
  }
}

async function safeTxtValues(name: string, signal: AbortSignal): Promise<string[]> {
  try {
    const out = await dns(name, 'TXT', signal);
    return out.values.map(txtText);
  } catch {
    return [];
  }
}

/**
 * Computes `DomainReadiness` for a self-hosted domain when `MAIL_PROVIDER=cloudflare` without calling AWS SES.
 */
export async function cloudflareDomainReadiness(
  runtime: Runtime,
  workspaceId: string,
  row: DomainRef,
  mode: 'create' | 'read' | 'verify' | 'cached' = 'read',
  storedHint?: { mx: MxReport | null; status: string | null },
): Promise<Readiness> {
  const stored = storedHint !== undefined
    ? storedHint
    : (await runtime.db
      .select({ mx: mailboxDomains.mx, status: mailboxDomains.status })
      .from(mailboxDomains)
      .where(and(eq(mailboxDomains.workspaceId, workspaceId), eq(mailboxDomains.domainId, row.id), isNull(mailboxDomains.parentId))))[0] ?? { mx: null, status: null };

  if (mode === 'cached') {
    const mx = stored.mx;
    const receivingReady = stored.status === 'active' && mx?.state === 'active';
    return {
      id: row.id,
      name: row.name,
      region: row.region,
      verificationStatus: receivingReady ? 'SUCCESS' : 'PENDING',
      verified: receivingReady,
      dkimStatus: receivingReady ? 'SUCCESS' : 'PENDING',
      dmarc: null,
      ready: receivingReady,
      sending: receivingReady ? 'verified' : 'pending',
      receiving: receivingReady ? 'verified' : 'pending',
      mailFromDomain: null,
      mailFromStatus: null,
      dnsStatus: 'available',
      dnsUnavailableReason: 'Open the domain to refresh DNS details.',
      dns: [
        { name: row.name, type: 'TXT', value: 'v=spf1 include:_spf.mx.cloudflare.net ~all', purpose: 'sending', status: receivingReady ? 'verified' : 'pending' },
        { name: `cf-bounce._domainkey.${row.name}`, type: 'TXT', value: 'v=DKIM1; k=rsa; p=...', purpose: 'sending', status: receivingReady ? 'verified' : 'pending' },
        { ...(mx?.expected ?? expectedCloudflareMx(row.name)), purpose: 'receiving', status: mx?.state === 'active' ? 'verified' : 'pending' },
      ],
    };
  }

  await ensureCloudflareMailboxRegion(runtime, workspaceId, row.region);

  const signal = AbortSignal.timeout(5000);
  const bounceHost = `cf-bounce.${row.name}`;
  const defaultDkimHost = `cf-bounce._domainkey.${row.name}`;

  const [apexTxt, bounceTxt, defaultDkimTxt, mx, apiStatus, dmarcObs] = await Promise.all([
    safeTxtValues(row.name, signal),
    safeTxtValues(bounceHost, signal),
    safeTxtValues(defaultDkimHost, signal),
    checkCloudflareMx(row.name, signal),
    fetchCloudflareSendingStatus(runtime, row.name, signal),
    mode === 'create' ? Promise.resolve(null) : localDmarc(row.name, bounceHost, mode === 'verify'),
  ]);

  let dkimHost = apiStatus?.dkimName ?? defaultDkimHost;
  let dkimValues = dkimHost === defaultDkimHost ? defaultDkimTxt : await safeTxtValues(dkimHost, signal);
  if (!dkimValues.some(isValidDkimTxt) && apiStatus?.dkimName && apiStatus.dkimName !== defaultDkimHost && defaultDkimTxt.some(isValidDkimTxt)) {
    dkimHost = defaultDkimHost;
    dkimValues = defaultDkimTxt;
  }

  const apexSpfMatches = apexTxt.filter(v => /^v=spf1(?:\s|$)/i.test(v));
  const bounceSpfMatches = bounceTxt.filter(v => /^v=spf1(?:\s|$)/i.test(v));
  const apexSpfReady = apexSpfMatches.length === 1 && spfIncludesCloudflare(apexSpfMatches[0]!);
  const bounceSpfReady = bounceSpfMatches.length === 1 && spfIncludesCloudflare(bounceSpfMatches[0]!);
  const spfReady = apexSpfReady || bounceSpfReady;

  const matchedDkimValue = dkimValues.find(isValidDkimTxt) ?? apiStatus?.dkimValue;
  const dkimReady = Boolean(apiStatus?.verified || (matchedDkimValue && isValidDkimTxt(matchedDkimValue)));
  const sendingReady = Boolean(apiStatus?.verified || (spfReady && dkimReady));

  // Sync mailbox_domains state when Cloudflare Email Routing MX is active or already tracked.
  let effectiveStatus = stored.status;
  if (!stored.status && mx.state === 'active') {
    const now = new Date().toISOString();
    await runtime.db.insert(mailboxDomains).values({
      id: id('mdom'),
      workspaceId,
      domainId: row.id,
      name: row.name,
      region: row.region,
      status: 'active',
      mx,
      checkedAt: mx.checkedAt,
      enabledAt: now,
    }).onConflictDoNothing();
    effectiveStatus = 'active';
  } else if (stored.status === 'provisioning') {
    const nextStatus = mx.state === 'active' ? 'active' : 'waiting_for_mx';
    const now = new Date().toISOString();
    await runtime.db.update(mailboxDomains).set({
      status: nextStatus,
      mx,
      checkedAt: mx.checkedAt,
      enabledAt: now,
      lastError: null,
      updatedAt: now,
    }).where(and(eq(mailboxDomains.workspaceId, workspaceId), eq(mailboxDomains.domainId, row.id), isNull(mailboxDomains.parentId)));
    effectiveStatus = nextStatus;
  } else if (stored.status === 'waiting_for_mx' || stored.status === 'active') {
    await saveMailboxMx(runtime.db, workspaceId, row.id, mx);
    if (mx.state === 'active') effectiveStatus = 'active';
  }

  const receivingReady = effectiveStatus === 'active' && mx.state === 'active';
  const spfRecordHost = bounceSpfReady && !apexSpfReady ? bounceHost : row.name;
  const spfRecordValue = bounceSpfReady && !apexSpfReady
    ? bounceSpfMatches[0]!
    : apexSpfReady
      ? apexSpfMatches[0]!
      : 'v=spf1 include:_spf.mx.cloudflare.net ~all';

  const dnsRecords: Readiness['dns'] = [
    {
      name: spfRecordHost,
      type: 'TXT',
      value: spfRecordValue,
      purpose: 'sending',
      status: spfReady || sendingReady ? 'verified' : 'pending',
    },
    {
      name: dkimHost,
      type: 'TXT',
      value: matchedDkimValue ?? 'v=DKIM1; k=rsa; p=...',
      purpose: 'sending',
      status: dkimReady ? 'verified' : 'pending',
      ...(dkimReady ? {} : { note: `Run \`wrangler email sending enable ${row.name}\` in Cloudflare to publish the DKIM key.` }),
    },
    {
      ...mx.expected,
      purpose: 'receiving',
      status: mx.state === 'active' ? 'verified' : 'pending',
    },
  ];

  const dmarc = dmarcView(dmarcObs, {
    VerificationStatus: sendingReady ? 'SUCCESS' : 'PENDING',
    DkimAttributes: { SigningEnabled: dkimReady, Status: dkimReady ? 'SUCCESS' : 'PENDING' },
    ...(bounceSpfReady ? { MailFromAttributes: { MailFromDomain: bounceHost, MailFromDomainStatus: 'SUCCESS', BehaviorOnMxFailure: 'USE_DEFAULT_VALUE' } } : {}),
  });
  if (dmarc?.status === 'missing' && dmarcObs?.recommend) {
    dnsRecords.push({
      name: `_dmarc.${row.name}`,
      type: 'TXT',
      value: 'v=DMARC1; p=none',
      purpose: 'dmarc',
      status: 'pending',
      note: `Recommended only if no policy exists. ${productName} does not collect aggregate reports.`,
    });
  }

  return {
    id: row.id,
    name: row.name,
    region: row.region,
    verificationStatus: sendingReady ? 'SUCCESS' : 'PENDING',
    verified: sendingReady,
    dkimStatus: dkimReady ? 'SUCCESS' : 'PENDING',
    dmarc,
    ready: sendingReady,
    sending: sendingReady ? 'verified' : 'pending',
    receiving: receivingReady ? 'verified' : 'pending',
    mailFromDomain: bounceSpfReady ? bounceHost : null,
    mailFromStatus: bounceSpfReady ? 'SUCCESS' : null,
    dnsStatus: 'available',
    dnsUnavailableReason: null,
    dns: dnsRecords,
  };
}
