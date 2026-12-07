import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const e = process.env;
for (const req of ['CF_ACCOUNT_ID', 'CF_HYPERDRIVE_ID', 'PUBLIC_URL', 'CF_CUSTOM_DOMAIN']) {
  if (!e[req]) throw new Error(`Missing required environment variable: ${req}`);
}

const workerName = e.CF_WORKER_NAME || 'nightmail';
const customDomain = e.CF_CUSTOM_DOMAIN;
const attachmentsBucket = e.NIGHTMAIL_ATTACHMENTS_BUCKET || 'nightmail-attachments';
const mailBucket = e.NIGHTMAIL_MAIL_BUCKET || 'nightmail-mail';

const vars = {
  PUBLIC_URL: e.PUBLIC_URL,
  MULTI_TENANT: 'false',
  MAIL_PROVIDER: e.MAIL_PROVIDER || 'cloudflare',
  ENABLE_LIVE_SES: e.ENABLE_LIVE_SES || 'true',
  DEFAULT_SES_REGION: e.DEFAULT_SES_REGION || 'us-east-1',
  NIGHTMAIL_MAIL_STORE: 'r2',
  NIGHTMAIL_MAIL_BUCKET: mailBucket,
  JOB_CONCURRENCY: '4',
  DISPATCH_SHARDS: '1',
  WORK_QUEUE_NAME: 'nightmail-work',
  WEBHOOK_QUEUE_NAME: 'nightmail-webhooks',
  FEEDBACK_QUEUE_NAME: 'nightmail-feedback-v2',
  FEEDBACK_DLQ_NAME: 'nightmail-feedback-v2-dlq',
  LEGACY_FEEDBACK_DLQ_NAME: 'nightmail-feedback-dlq',
};

if (e.CF_ACCESS_TEAM_DOMAIN) vars.CF_ACCESS_TEAM_DOMAIN = e.CF_ACCESS_TEAM_DOMAIN;
if (e.CF_ACCESS_AUD) vars.CF_ACCESS_AUD = e.CF_ACCESS_AUD;
if (e.CF_ACCESS_ALLOWED_EMAILS) vars.CF_ACCESS_ALLOWED_EMAILS = e.CF_ACCESS_ALLOWED_EMAILS;

const config = {
  $schema: './node_modules/wrangler/config-schema.json',
  name: workerName,
  define: { NIGHTMAIL_AWS_NAMES: 'true' },
  account_id: e.CF_ACCOUNT_ID,
  workers_dev: false,
  routes: [{ pattern: customDomain, custom_domain: true }],
  main: 'src/worker.ts',
  compatibility_date: '2026-09-08',
  compatibility_flags: ['nodejs_compat'],
  alias: { '@aws-sdk/xml-builder': '@aws-sdk/xml-builder/dist-cjs/index.js' },
  assets: {
    directory: '../app/dist',
    binding: 'ASSETS',
    not_found_handling: 'none',
    run_worker_first: [
      '/', '/v1', '/v1/*', '/api', '/api/*', '/mcp', '/mcp/*',
      '/.well-known', '/.well-known/*', '/unsubscribe', '/unsubscribe/*',
      '/i/*', '/health', '/health/*', '/internal/*',
      '/openapi.json', '/docs.md', '/docs/operations/*', '/docs/tags/*', '/llms.txt',
    ],
  },
  vars,
  send_email: [{ name: 'EMAIL' }],
  durable_objects: {
    bindings: [
      { name: 'DISPATCHER', class_name: 'DispatcherShard' },
      { name: 'CAMPAIGN_ROOMS', class_name: 'CampaignRoom' },
    ],
  },
  migrations: [{ tag: 'v1', new_sqlite_classes: ['DispatcherShard', 'CampaignRoom'] }],
  hyperdrive: [{ binding: 'HYPERDRIVE', id: e.CF_HYPERDRIVE_ID }],
  browser: { binding: 'BROWSER' },
  r2_buckets: [
    { binding: 'ATTACHMENTS', bucket_name: attachmentsBucket },
    { binding: 'MAIL', bucket_name: mailBucket },
  ],
  queues: {
    producers: [
      { binding: 'WAKE_QUEUE', queue: 'nightmail-work' },
      { binding: 'WEBHOOK_QUEUE', queue: 'nightmail-webhooks' },
      { binding: 'FEEDBACK_QUEUE', queue: 'nightmail-feedback-v2' },
      { binding: 'FEEDBACK_DLQ', queue: 'nightmail-feedback-v2-dlq' },
      { binding: 'LEGACY_FEEDBACK_DLQ', queue: 'nightmail-feedback-dlq' },
    ],
    consumers: [
      { queue: 'nightmail-work', max_batch_size: 1, max_batch_timeout: 0, max_retries: 3, max_concurrency: 4 },
      { queue: 'nightmail-webhooks', max_batch_size: 1, max_batch_timeout: 0, max_retries: 3, max_concurrency: 4 },
      { queue: 'nightmail-feedback-v2', max_batch_size: 100, max_batch_timeout: 0, max_retries: 5, max_concurrency: 4, dead_letter_queue: 'nightmail-feedback-v2-dlq' },
      { queue: 'nightmail-feedback-v2-dlq', max_batch_size: 10, max_batch_timeout: 1, max_retries: 100, retry_delay: 300, max_concurrency: 1, dead_letter_queue: 'nightmail-feedback-dlq' },
      { queue: 'nightmail-feedback-dlq', max_batch_size: 10, max_batch_timeout: 1, max_retries: 100, retry_delay: 300, max_concurrency: 1, dead_letter_queue: 'nightmail-feedback-v2-dlq' },
    ],
  },
  triggers: { crons: ['* * * * *', '7 * * * *'] },
  ratelimits: [
    { name: 'ADMISSION', namespace_id: '8793301', simple: { limit: 6000, period: 60 } },
    { name: 'SNS_CERT_MISSES', namespace_id: '8793302', simple: { limit: 60, period: 60 } },
  ],
  observability: {
    enabled: true,
    head_sampling_rate: 1,
    redact_query_string: true,
    logs: { enabled: true, invocation_logs: false },
    traces: { enabled: false },
  },
};

const outPath = resolve(dirname(fileURLToPath(import.meta.url)), '../wrangler.selfhosted.jsonc');
writeFileSync(outPath, JSON.stringify(config, null, 2) + '\n');
console.log(`Wrote wrangler.selfhosted.jsonc for ${workerName} (${customDomain})`);
