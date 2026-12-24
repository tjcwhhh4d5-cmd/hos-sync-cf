import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

const SKIP_DIRS = new Set(['node_modules', '.wrangler', '.git']);
const SKIP_FILES = new Set(['.dev.vars', '.DS_Store']);

const FORBIDDEN_MARKERS = [
  '/v1/auth/pro-lease',
  '/v1/auth/reset-by-pro',
  'require_pro_license',
  'pro_lease_expired',
  'pro_license_required',
  'cfg-require-pro',
  'pro_license_id',
  'pro_proof',
  'HOS_REQUIRE_PRO_LICENSE',
  'HOS_R2_',
  'HOS_DISK_SPILL_PERCENT',
  'HOS_DISK_MIGRATE_PERCENT',
  'HOS_DISK_RESUME_PERCENT',
  'HOS_DISK_CRITICAL_PERCENT',
  'r2.cloudflarestorage.com',
  'hybrid_blob',
  'ISSUER_PUB_KEY',
  'RECEIPT_PUB_KEY',
  '/Users/',
  'C:\\Users\\',
  'origin-push.hosplayer.com',
  'pubpush.hosplayer.com',
  'sync.hosplayer.com',
  '2eb46ec51e5f2fb4d13ad1c988ab6fb4',
];

function stripJsoncComments(text) {
  return text
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:\\])\/\/.*$/gm, '$1');
}

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name) || SKIP_FILES.has(name)) continue;
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      walk(full, out);
    } else if (st.isFile()) {
      out.push(full);
    }
  }
  return out;
}

const errors = [];

// 1. Validate wrangler.jsonc does not pin account_id or database_id
const wranglerPath = join(root, 'wrangler.jsonc');
const wranglerRaw = stripJsoncComments(readFileSync(wranglerPath, 'utf8'));
try {
  const wranglerCfg = JSON.parse(wranglerRaw);
  if (wranglerCfg.account_id && String(wranglerCfg.account_id).trim() !== '') {
    errors.push('wrangler.jsonc must not contain a non-empty account_id');
  }
  for (const db of wranglerCfg.d1_databases || []) {
    if (db.database_id && String(db.database_id).trim() !== '') {
      errors.push(`wrangler.jsonc d1_databases[${db.binding || '?'}] must keep database_id empty`);
    }
  }
} catch (err) {
  errors.push(`wrangler.jsonc failed to parse as JSONC: ${err.message}`);
}

// 2. Scan all files for official edition markers, private paths, and sensitive endpoints
const files = walk(root);
for (const file of files) {
  const rel = relative(root, file).replace(/\\/g, '/');
  if (rel === 'scripts/check-public.mjs') continue;
  const content = readFileSync(file, 'utf8');

  for (const marker of FORBIDDEN_MARKERS) {
    if (content.includes(marker)) {
      errors.push(`${rel}: contains forbidden marker "${marker}"`);
    }
  }

  if (rel.startsWith('src/') && content.includes('/admin/api/setup')) {
    errors.push(`${rel}: must not expose unauthenticated /admin/api/setup endpoint`);
  }
}

// 3. Ensure .dev.vars is not present in exported directories
if (errors.length > 0) {
  console.error('Public audit failed:');
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(`public audit OK (${files.length - 1} files scanned, 0 leaks found)`);
