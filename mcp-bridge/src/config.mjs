import fs from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_REPO_ROOT = path.resolve(HERE, '..', '..');

const PAIRING_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const DEFAULT_ALLOWED_HTTPS_ORIGINS = Object.freeze([
  'https://oauth-redirect.googleusercontent.com',
  'https://gemini.google.com',
  'https://vertexaisearch.cloud.google.com',
]);

export function parseDotEnv(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return {};
  const raw = fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
  const out = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let value = trimmed.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1);
    }
    out[key] = value;
  }
  return out;
}

export function loadEnvFiles(repoRoot = DEFAULT_REPO_ROOT) {
  return {
    ...parseDotEnv(path.join(repoRoot, '.env')),
    ...parseDotEnv(path.join(repoRoot, 'mcp-bridge', '.env')),
  };
}

export function resolveBridgeDataDir(
  repoRoot = DEFAULT_REPO_ROOT,
  overrideDir = undefined,
  env = process.env,
) {
  const fromOverride = typeof overrideDir === 'string' && overrideDir.trim() ? overrideDir.trim() : '';
  const fromEnv = typeof env?.MCP_BRIDGE_DATA_DIR === 'string' && env.MCP_BRIDGE_DATA_DIR.trim()
    ? env.MCP_BRIDGE_DATA_DIR.trim()
    : '';
  return path.resolve(fromOverride || fromEnv || path.join(repoRoot, '.localdata', 'mcp-bridge'));
}

function writeAtomicJson(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const temp = path.join(
    path.dirname(filePath),
    `.${path.basename(filePath)}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`,
  );
  try {
    fs.writeFileSync(temp, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(temp, filePath);
  } catch (error) {
    try {
      if (fs.existsSync(temp)) fs.unlinkSync(temp);
    } catch {}
    throw error;
  }
}

function generatePairingCode() {
  const bytes = randomBytes(12);
  let chars = '';
  for (let i = 0; i < 12; i++) {
    chars += PAIRING_ALPHABET[bytes[i] % PAIRING_ALPHABET.length];
  }
  return `${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}`;
}

function generateCredentials() {
  return {
    ownerPairingCode: generatePairingCode(),
    oauthClientId: 'gemini-pc-' + randomBytes(8).toString('hex'),
    oauthClientSecret: randomBytes(32).toString('base64url'),
    bearerToken: randomBytes(32).toString('base64url'),
    createdAt: new Date().toISOString(),
  };
}

function hasAllCredentials(creds) {
  if (!creds || typeof creds !== 'object') return false;
  return ['ownerPairingCode', 'oauthClientId', 'oauthClientSecret', 'bearerToken'].every(
    (k) => typeof creds[k] === 'string' && creds[k].trim().length >= 8,
  );
}

export function loadOrCreateCredentials({ dataDir, env = process.env, rotate = false } = {}) {
  if (!dataDir) throw new Error('dataDir is required');
  fs.mkdirSync(dataDir, { recursive: true });
  const credFile = path.join(dataDir, 'credentials.json');
  const oauthStateFile = path.join(dataDir, 'oauth-state.json');

  let creds = null;
  if (rotate) {
    try {
      fs.rmSync(oauthStateFile, { force: true });
    } catch {}
  } else if (fs.existsSync(credFile)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(credFile, 'utf8'));
      if (hasAllCredentials(parsed)) creds = parsed;
    } catch {
      creds = null;
    }
  }

  if (!creds) {
    creds = generateCredentials();
    writeAtomicJson(credFile, creds);
  }

  const pick = (envKey, fallback) => {
    const raw = env?.[envKey];
    if (raw === undefined || raw === null) return fallback;
    const trimmed = String(raw).trim();
    return trimmed ? trimmed : fallback;
  };

  const merged = {
    ownerPairingCode: pick('OWNER_PAIRING_CODE', creds.ownerPairingCode),
    oauthClientId: pick('OAUTH_CLIENT_ID', creds.oauthClientId),
    oauthClientSecret: pick('OAUTH_CLIENT_SECRET', creds.oauthClientSecret),
    bearerToken: pick('MCP_BEARER_TOKEN', creds.bearerToken),
    createdAt: creds.createdAt,
  };

  if (!hasAllCredentials(merged)) {
    throw new Error('Bridge credentials must be non-empty strings of at least 8 characters.');
  }
  return merged;
}

function parseExtraOrigins(raw) {
  if (!raw || typeof raw !== 'string') return [];
  const out = [];
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    let u;
    try {
      u = new URL(trimmed);
    } catch {
      throw new Error(`Invalid ALLOWED_REDIRECT_ORIGINS entry: ${trimmed}`);
    }
    if (u.protocol !== 'https:') {
      throw new Error(`ALLOWED_REDIRECT_ORIGINS entries must use https:// (${trimmed})`);
    }
    out.push(u.origin);
  }
  return out;
}

export function isAllowedRedirectUri(uri, extraOrigins = []) {
  if (typeof uri !== 'string' || !uri.trim()) return false;
  let u;
  try {
    u = new URL(uri);
  } catch {
    return false;
  }
  if (u.username || u.password || u.hash) return false;
  if (u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost')) {
    return true;
  }
  if (u.protocol !== 'https:') return false;
  if (DEFAULT_ALLOWED_HTTPS_ORIGINS.includes(u.origin)) return true;
  if (Array.isArray(extraOrigins) && extraOrigins.includes(u.origin)) return true;
  return false;
}

export function loadConfig({
  repoRoot = DEFAULT_REPO_ROOT,
  dataDir = undefined,
  env = undefined,
  rotate = false,
  rateLimits = undefined,
} = {}) {
  const fileEnv = env ? {} : loadEnvFiles(repoRoot);
  const effectiveEnv = env ? env : { ...fileEnv, ...process.env };

  const rawPort = effectiveEnv.MCP_PORT !== undefined && String(effectiveEnv.MCP_PORT).trim() !== ''
    ? Number(effectiveEnv.MCP_PORT)
    : 3847;
  if (!Number.isSafeInteger(rawPort) || rawPort < 1 || rawPort > 65535) {
    throw new Error(`Invalid MCP_PORT: ${effectiveEnv.MCP_PORT} (expected integer 1..65535)`);
  }

  const rawPublic = typeof effectiveEnv.PUBLIC_BASE_URL === 'string' && effectiveEnv.PUBLIC_BASE_URL.trim()
    ? effectiveEnv.PUBLIC_BASE_URL.trim().replace(/\/+$/, '')
    : `http://127.0.0.1:${rawPort}`;

  let parsedPublic;
  try {
    parsedPublic = new URL(rawPublic);
  } catch {
    throw new Error(`Invalid PUBLIC_BASE_URL: ${rawPublic}`);
  }
  if (parsedPublic.username || parsedPublic.password) {
    throw new Error('PUBLIC_BASE_URL must not contain credentials.');
  }
  const isLoopback = parsedPublic.hostname === '127.0.0.1' || parsedPublic.hostname === 'localhost';
  if (parsedPublic.protocol !== 'https:' && !(parsedPublic.protocol === 'http:' && isLoopback)) {
    throw new Error('PUBLIC_BASE_URL must use https:// for non-loopback hosts.');
  }
  const publicBaseUrl = `${parsedPublic.origin}${parsedPublic.pathname === '/' ? '' : parsedPublic.pathname.replace(/\/+$/, '')}`;

  const resolvedDataDir = resolveBridgeDataDir(repoRoot, dataDir, effectiveEnv);
  const creds = loadOrCreateCredentials({ dataDir: resolvedDataDir, env: effectiveEnv, rotate });
  const extraRedirectOrigins = parseExtraOrigins(effectiveEnv.ALLOWED_REDIRECT_ORIGINS);
  const allowedHosts = new Set([
    '127.0.0.1',
    'localhost',
    parsedPublic.hostname.toLowerCase(),
  ]);

  return {
    repoRoot,
    dataDir: resolvedDataDir,
    port: rawPort,
    publicBaseUrl,
    allowedHosts,
    extraRedirectOrigins,
    ...creds,
    rateLimits: rateLimits || {
      registerMaxPerHour: 10,
      authorizeFailMaxPer15Min: 10,
    },
  };
}
