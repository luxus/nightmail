import { and, eq, isNull, sql } from 'drizzle-orm';
import { productName } from '../brand.js';
import type { DbExecutor, Runtime } from '../core/types.js';
import { mailboxDomains, mailboxRegions, type MxReport } from '../db/mailbox.js';
import { boundMailBucket } from '../mailbox/objects.js';
import { saveMailboxMx } from '../mailbox/setup.js';
import { dmarcView, localDmarc } from './dmarc.js';
import type { DomainRef, Readiness } from './hosted.js';
import { dns, dohQuery, fqdn, txtText } from './public-dns.js';
import { spfIncludesCloudflare } from './record-check.js';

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
      bucket: sql`CASE WHEN ${mailboxRegions.bucket} IS NULL OR ${mailboxRegions.bucket} = 'local:' THEN ${bucket} ELSE ${mailboxRegions.bucket} END`,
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

async function safeTxtValues(name: string, signal: AbortSignal): Promise<string[] | null> {
  try {
    const out = await dns(name, 'TXT', signal);
    return out.values.map(txtText);
  } catch {
    return null;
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
      verificationStatus: 'NOT_STARTED',
      verified: false,
      dkimStatus: 'NOT_STARTED',
      dmarc: null,
      ready: false,
      sending: 'pending',
      receiving: receivingReady ? 'verified' : 'pending',
      mailFromDomain: null,
      mailFromStatus: null,
      dnsStatus: 'unavailable',
      dnsUnavailableReason: 'Open the domain to refresh DNS details.',
      dns: [
        { name: `cf-bounce.${row.name}`, type: 'TXT', value: 'v=spf1 include:_spf.mx.cloudflare.net ~all', purpose: 'sending', status: 'pending' },
        { name: `cf-bounce._domainkey.${row.name}`, type: 'TXT', value: 'v=DKIM1; k=rsa; p=...', purpose: 'sending', status: 'pending' },
        { ...(mx?.expected ?? expectedCloudflareMx(row.name)), purpose: 'receiving', status: mx?.state === 'active' ? 'verified' : 'pending' },
      ],
    };
  }

  // Only mutating domain routes (create / verify) persist region or MX status updates; read stays strictly read-only.
  if (mode === 'create' || mode === 'verify') {
    await ensureCloudflareMailboxRegion(runtime, workspaceId, row.region);
  }

  const signal = AbortSignal.timeout(5000);
  const bounceHost = `cf-bounce.${row.name}`;
  const dkimHost = `cf-bounce._domainkey.${row.name}`;

  const [apexTxt, bounceTxt, dkimValues, mx, dmarcObs] = await Promise.all([
    safeTxtValues(row.name, signal),
    safeTxtValues(bounceHost, signal),
    safeTxtValues(dkimHost, signal),
    checkCloudflareMx(row.name, signal),
    mode === 'create' ? Promise.resolve(null) : localDmarc(row.name, bounceHost, mode === 'verify'),
  ]);

  const dnsLookupFailed = apexTxt === null || bounceTxt === null || dkimValues === null;
  const apexSpfMatches = (apexTxt ?? []).filter(v => /^v=spf1(?:\s|$)/i.test(v));
  const bounceSpfMatches = (bounceTxt ?? []).filter(v => /^v=spf1(?:\s|$)/i.test(v));
  const apexSpfReady = apexSpfMatches.length === 1 && spfIncludesCloudflare(apexSpfMatches[0]!);
  const bounceSpfReady = bounceSpfMatches.length === 1 && spfIncludesCloudflare(bounceSpfMatches[0]!);
  const spfReady = apexSpfReady || bounceSpfReady;

  const matchedDkimValue = (dkimValues ?? []).find(isValidDkimTxt);
  const dkimReady = Boolean(matchedDkimValue);
  const sendingReady = spfReady && dkimReady;

  // Sync already-enabled mailbox_domains rows on explicit verify; never auto-enable receiving on read.
  let effectiveStatus = stored.status;
  if (mode === 'verify') {
    if (stored.status === 'provisioning') {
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
  }

  const receivingReady = effectiveStatus === 'active' && mx.state === 'active';
  // Cloudflare Email Sending publishes SPF on cf-bounce.<domain> by default (avoiding conflicts with existing apex SPF),
  // while still treating apex SPF with include:_spf.mx.cloudflare.net as verified when present.
  const spfRecordHost = apexSpfReady && !bounceSpfReady ? row.name : bounceHost;
  const spfRecordValue = bounceSpfReady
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
      status: spfReady ? 'verified' : 'pending',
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
    dnsStatus: dnsLookupFailed && !sendingReady ? 'unavailable' : 'available',
    dnsUnavailableReason: dnsLookupFailed && !sendingReady ? 'DNS lookup failed; retry shortly.' : null,
    dns: dnsRecords,
  };
}
