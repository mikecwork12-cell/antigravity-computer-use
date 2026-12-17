import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { isAllowedRedirectUri } from './config.mjs';

const ACCESS_TTL_MS = 60 * 60 * 1000; // 1 hour
const REFRESH_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const AUTH_CODE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const CONSENT_TTL_MS = 10 * 60 * 1000; // 10 minutes
const MAX_DCR_CLIENTS = 25;
const SCOPE = 'desktop:control';

function sha256Hex(value) {
  return createHash('sha256').update(String(value)).digest('hex');
}

function sha256Base64Url(value) {
  return createHash('sha256').update(String(value)).digest('base64url');
}

function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const da = createHash('sha256').update(a).digest();
  const db = createHash('sha256').update(b).digest();
  return timingSafeEqual(da, db);
}

function escapeHtml(text) {
  return String(text ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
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

class SlidingWindowLimiter {
  constructor(maxHits, windowMs) {
    this.maxHits = maxHits;
    this.windowMs = windowMs;
    this.hits = new Map();
  }

  _prune(key, now) {
    const arr = this.hits.get(key);
    if (!arr) return [];
    const kept = arr.filter((t) => now - t < this.windowMs);
    if (kept.length) this.hits.set(key, kept);
    else this.hits.delete(key);
    return kept;
  }

  isLimited(key, now = Date.now()) {
    const kept = this._prune(key, now);
    return kept.length >= this.maxHits;
  }

  record(key, now = Date.now()) {
    const kept = this._prune(key, now);
    kept.push(now);
    this.hits.set(key, kept);
    return kept.length <= this.maxHits;
  }

  reset(key) {
    this.hits.delete(key);
  }
}

function createPersistentStore(dataDir) {
  const stateFile = path.join(dataDir, 'oauth-state.json');
  const state = {
    clients: [],
    accessTokens: {},
    refreshTokens: {},
  };

  if (fs.existsSync(stateFile)) {
    try {
      const loaded = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
      if (Array.isArray(loaded.clients)) state.clients = loaded.clients.slice(-MAX_DCR_CLIENTS);
      if (loaded.accessTokens && typeof loaded.accessTokens === 'object') {
        state.accessTokens = loaded.accessTokens;
      }
      if (loaded.refreshTokens && typeof loaded.refreshTokens === 'object') {
        state.refreshTokens = loaded.refreshTokens;
      }
    } catch {
      // Corrupt state falls back to empty cleanly.
    }
  }

  const pruneExpired = (now = Date.now()) => {
    let changed = false;
    for (const [hash, entry] of Object.entries(state.accessTokens)) {
      if (!entry || !Number.isFinite(entry.expiresAt) || entry.expiresAt <= now) {
        delete state.accessTokens[hash];
        changed = true;
      }
    }
    for (const [hash, entry] of Object.entries(state.refreshTokens)) {
      if (!entry || !Number.isFinite(entry.expiresAt) || entry.expiresAt <= now) {
        delete state.refreshTokens[hash];
        changed = true;
      }
    }
    return changed;
  };

  const persist = () => {
    pruneExpired();
    writeAtomicJson(stateFile, state);
  };

  if (pruneExpired()) persist();

  return {
    getClient(clientId) {
      return state.clients.find((c) => c.client_id === clientId) || null;
    },
    addClient(client) {
      state.clients = state.clients.filter((c) => c.client_id !== client.client_id);
      state.clients.push(client);
      while (state.clients.length > MAX_DCR_CLIENTS) state.clients.shift();
      persist();
      return client;
    },
    saveTokens({ accessToken, refreshToken, clientId, scope, resource }) {
      const now = Date.now();
      if (accessToken) {
        state.accessTokens[sha256Hex(accessToken)] = {
          clientId,
          scope,
          resource,
          expiresAt: now + ACCESS_TTL_MS,
        };
      }
      if (refreshToken) {
        state.refreshTokens[sha256Hex(refreshToken)] = {
          clientId,
          scope,
          resource,
          expiresAt: now + REFRESH_TTL_MS,
        };
      }
      persist();
    },
    findAccessToken(rawToken) {
      if (typeof rawToken !== 'string' || !rawToken) return null;
      const hash = sha256Hex(rawToken);
      const entry = state.accessTokens[hash];
      if (!entry) return null;
      if (entry.expiresAt <= Date.now()) {
        delete state.accessTokens[hash];
        persist();
        return null;
      }
      return entry;
    },
    findRefreshToken(rawToken) {
      if (typeof rawToken !== 'string' || !rawToken) return null;
      const hash = sha256Hex(rawToken);
      const entry = state.refreshTokens[hash];
      if (!entry) return null;
      if (entry.expiresAt <= Date.now()) {
        delete state.refreshTokens[hash];
        persist();
        return null;
      }
      return entry;
    },
    revokeToken(rawToken) {
      if (typeof rawToken !== 'string' || !rawToken) return false;
      const hash = sha256Hex(rawToken);
      const removedAccess = Object.hasOwn(state.accessTokens, hash);
      const removedRefresh = Object.hasOwn(state.refreshTokens, hash);
      delete state.accessTokens[hash];
      delete state.refreshTokens[hash];
      if (removedAccess || removedRefresh) persist();
      return removedAccess || removedRefresh;
    },
  };
}

function renderConsentHtml({ csrfToken, clientName, redirectHost, scope, errorMessage }) {
  const errorBanner = errorMessage
    ? `<div class="error" role="alert">${escapeHtml(errorMessage)}</div>`
    : '';
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authorize Desktop Access — Antigravity Computer Use</title>
  <style>
    :root { color-scheme: dark; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #0d1117; color: #e6edf3; padding: 20px; }
    .card { width: 100%; max-width: 440px; background: #161b22; border: 1px solid #30363d; border-radius: 14px; padding: 26px; box-shadow: 0 16px 40px rgba(0,0,0,0.45); }
    h1 { margin: 0 0 8px; font-size: 20px; font-weight: 650; }
    p { margin: 0 0 14px; color: #9da7b3; font-size: 14px; line-height: 1.5; }
    .meta { background: #0d1117; border: 1px solid #30363d; border-radius: 10px; padding: 12px 14px; margin-bottom: 16px; font-size: 13px; }
    .meta div { display: flex; justify-content: space-between; gap: 12px; padding: 4px 0; }
    .meta span { color: #8b949e; }
    .meta strong { color: #e6edf3; word-break: break-word; text-align: right; }
    .safety { background: rgba(56, 139, 253, 0.12); border: 1px solid rgba(56, 139, 253, 0.35); border-radius: 10px; padding: 11px 13px; font-size: 12.5px; color: #b6d6ff; margin-bottom: 16px; line-height: 1.45; }
    .error { background: rgba(248, 81, 73, 0.14); border: 1px solid rgba(248, 81, 73, 0.5); color: #ffb4af; border-radius: 8px; padding: 10px 12px; font-size: 13px; margin-bottom: 14px; }
    label { display: block; font-size: 13px; font-weight: 600; margin-bottom: 6px; }
    input[type=password] { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #30363d; background: #0d1117; color: #e6edf3; font-size: 15px; letter-spacing: 0.04em; margin-bottom: 16px; }
    input[type=password]:focus { outline: 2px solid #58a6ff; border-color: #58a6ff; }
    .actions { display: flex; flex-direction: row-reverse; gap: 10px; }
    button { flex: 1; padding: 10px 14px; border-radius: 8px; border: 1px solid transparent; font-size: 14px; font-weight: 600; cursor: pointer; }
    button:disabled { opacity: 0.65; cursor: wait; }
    .approve { background: #238636; color: #ffffff; }
    .approve:hover:not(:disabled) { background: #2ea043; }
    .deny { background: #21262d; color: #e6edf3; border-color: #30363d; }
    .deny:hover:not(:disabled) { background: #30363d; }
  </style>
</head>
<body>
  <main class="card">
    <h1>Authorize Gemini PC Control</h1>
    <p>Enter the <strong>Owner Pairing Passcode</strong> shown in your Windows bridge terminal to grant remote MCP access to this PC.</p>
    ${errorBanner}
    <div class="meta">
      <div><span>Application</span><strong>${escapeHtml(clientName)}</strong></div>
      <div><span>Callback Host</span><strong>${escapeHtml(redirectHost)}</strong></div>
      <div><span>Scope</span><strong>${escapeHtml(scope)}</strong></div>
    </div>
    <div class="safety">
      All native safety controls stay active: per-app approval cards, click-only terminals/IDEs, blocked password managers, and instant <strong>Esc</strong> / <strong>Ctrl+Alt+F12</strong> stop.
    </div>
    <form id="consent-form" method="POST" action="/oauth/authorize">
      <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
      <label for="passcode">Owner Pairing Passcode</label>
      <input id="passcode" name="passcode" type="password" autocomplete="off" placeholder="XXXX-XXXX-XXXX" autofocus>
      <div class="actions">
        <button class="approve" type="submit" name="decision" value="approve">Approve</button>
        <button class="deny" type="submit" name="decision" value="deny">Deny</button>
      </div>
    </form>
  </main>
  <script>
    (function () {
      var form = document.getElementById('consent-form');
      if (!form) return;
      var submitted = false;
      form.addEventListener('submit', function (event) {
        if (submitted) {
          event.preventDefault();
          return;
        }
        submitted = true;
        var submitter = event.submitter || form.querySelector('button.approve');
        if (submitter && submitter.name) {
          var hidden = document.createElement('input');
          hidden.type = 'hidden';
          hidden.name = submitter.name;
          hidden.value = submitter.value;
          form.appendChild(hidden);
        }
        var buttons = form.querySelectorAll('button[type="submit"]');
        for (var i = 0; i < buttons.length; i++) {
          buttons[i].disabled = true;
        }
        if (submitter) {
          submitter.textContent = submitter.value === 'deny' ? 'Denying…' : 'Approving…';
        }
      });
    })();
  </script>
</body>
</html>`;
}

function renderRedirectHtml({ targetUrl, outcome }) {
  const safeJsonUrl = JSON.stringify(targetUrl).replaceAll('<', '\\u003c');
  const heading = outcome === 'approved' ? 'Authorization Complete' : 'Authorization Denied';
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="refresh" content="0;url=${escapeHtml(targetUrl)}">
  <title>Redirecting to Gemini…</title>
  <style>
    :root { color-scheme: dark; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #0d1117; color: #e6edf3; padding: 20px; }
    .card { width: 100%; max-width: 440px; background: #161b22; border: 1px solid #30363d; border-radius: 14px; padding: 26px; text-align: center; }
    h1 { margin: 0 0 8px; font-size: 20px; font-weight: 650; }
    p { margin: 0 0 18px; color: #9da7b3; font-size: 14px; line-height: 1.5; }
    a.btn { display: inline-block; padding: 10px 18px; border-radius: 8px; background: #238636; color: #ffffff; text-decoration: none; font-weight: 600; font-size: 14px; }
    a.btn:hover { background: #2ea043; }
  </style>
</head>
<body>
  <main class="card">
    <h1>${heading}</h1>
    <p>Redirecting back to Gemini. If your browser did not redirect automatically, click below to finish connecting.</p>
    <a id="continue-link" class="btn" href="${escapeHtml(targetUrl)}">Continue to Gemini</a>
  </main>
  <script>window.location.replace(${safeJsonUrl});</script>
</body>
</html>`;
}

function renderSimpleErrorHtml(title, message) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>${escapeHtml(title)}</title>
  <style>
    :root { color-scheme: dark; font-family: system-ui, sans-serif; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #0d1117; color: #e6edf3; padding: 20px; }
    .card { max-width: 440px; background: #161b22; border: 1px solid #30363d; border-radius: 12px; padding: 24px; }
    h1 { margin: 0 0 8px; font-size: 18px; color: #ff7b72; }
    p { margin: 0; font-size: 14px; color: #9da7b3; line-height: 1.5; }
  </style>
</head>
<body>
  <main class="card">
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(message)}</p>
  </main>
</body>
</html>`;
}

function extractClientAuth(req) {
  const auth = req.headers.authorization;
  let basicId = null;
  let basicSecret = null;

  if (typeof auth === 'string' && auth.toLowerCase().startsWith('basic ')) {
    const raw = Buffer.from(auth.slice(6).trim(), 'base64').toString('utf8');
    const idx = raw.indexOf(':');
    if (idx < 0) return { error: 'Malformed Basic authorization header' };
    const rawId = raw.slice(0, idx);
    const rawSecret = raw.slice(idx + 1);
    try {
      basicId = decodeURIComponent(rawId.replaceAll('+', '%20'));
      basicSecret = decodeURIComponent(rawSecret.replaceAll('+', '%20'));
    } catch {
      basicId = rawId;
      basicSecret = rawSecret;
    }
  }

  const bodyId = typeof req.body?.client_id === 'string' ? req.body.client_id : null;
  const bodySecret = typeof req.body?.client_secret === 'string' ? req.body.client_secret : null;

  if (basicId !== null && bodyId !== null && basicId !== bodyId) {
    return { error: 'Conflicting client_id in Authorization header and request body' };
  }

  return {
    clientId: basicId ?? bodyId,
    clientSecret: basicSecret ?? bodySecret,
    usedBasic: basicId !== null,
  };
}

export function createOAuthSystem(config) {
  const store = createPersistentStore(config.dataDir);
  const router = express.Router();

  const pendingConsents = new Map();
  const authCodes = new Map();
  const registerLimiter = new SlidingWindowLimiter(
    config.rateLimits?.registerMaxPerHour ?? 10,
    60 * 60 * 1000,
  );
  const authFailLimiter = new SlidingWindowLimiter(
    config.rateLimits?.authorizeFailMaxPer15Min ?? 10,
    15 * 60 * 1000,
  );

  const clientIp = (req) => req.ip || req.socket?.remoteAddress || 'unknown';

  const pruneMaps = (now = Date.now()) => {
    for (const [k, v] of pendingConsents) if (v.expiresAt <= now) pendingConsents.delete(k);
    for (const [k, v] of authCodes) if (v.expiresAt <= now) authCodes.delete(k);
  };

  const resolveClient = (clientId) => {
    if (typeof clientId !== 'string' || !clientId) return null;
    if (constantTimeEqual(clientId, config.oauthClientId)) {
      return {
        client_id: config.oauthClientId,
        client_name: 'Gemini Custom App (Pre-Registered)',
        token_endpoint_auth_method: 'client_secret_post',
        client_secret_hash: sha256Hex(config.oauthClientSecret),
        isStatic: true,
      };
    }
    return store.getClient(clientId);
  };

  const isRedirectAllowedForClient = (client, redirectUri) => {
    if (!isAllowedRedirectUri(redirectUri, config.extraRedirectOrigins)) return false;
    if (client.isStatic) return true;
    return Array.isArray(client.redirect_uris) && client.redirect_uris.includes(redirectUri);
  };

  const logOAuth = (msg) => {
    process.stdout.write(`[oauth] ${msg}\n`);
  };

  const setHtmlSecurityHeaders = (res) => {
    res.set({
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
    });
  };

  const protectedResourceMetadata = (_req, res) => {
    res.json({
      resource: `${config.publicBaseUrl}/mcp`,
      authorization_servers: [config.publicBaseUrl],
      bearer_methods_supported: ['header'],
      scopes_supported: [SCOPE],
    });
  };

  router.get('/.well-known/oauth-protected-resource', protectedResourceMetadata);
  router.get('/.well-known/oauth-protected-resource/mcp', protectedResourceMetadata);

  router.get('/.well-known/oauth-authorization-server', (_req, res) => {
    res.json({
      issuer: config.publicBaseUrl,
      authorization_endpoint: `${config.publicBaseUrl}/oauth/authorize`,
      token_endpoint: `${config.publicBaseUrl}/oauth/token`,
      registration_endpoint: `${config.publicBaseUrl}/oauth/register`,
      revocation_endpoint: `${config.publicBaseUrl}/oauth/revoke`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
      code_challenge_methods_supported: ['S256'],
      scopes_supported: [SCOPE],
    });
  });

  // RFC 7591 Dynamic Client Registration
  router.post('/oauth/register', (req, res) => {
    const ip = clientIp(req);
    if (!registerLimiter.record(ip)) {
      logOAuth('register -> 429 rate_limited');
      return res.status(429).json({
        error: 'too_many_requests',
        error_description: 'Client registration rate limit exceeded. Try again later.',
      });
    }

    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const redirectUris = body.redirect_uris;
    if (!Array.isArray(redirectUris) || redirectUris.length === 0 || redirectUris.length > 10) {
      logOAuth('register -> 400 invalid_redirect_uri (empty)');
      return res.status(400).json({
        error: 'invalid_redirect_uri',
        error_description: 'redirect_uris must be a non-empty array of 1 to 10 URIs.',
      });
    }
    for (const uri of redirectUris) {
      if (!isAllowedRedirectUri(uri, config.extraRedirectOrigins)) {
        logOAuth(`register -> 400 invalid_redirect_uri (${String(uri).slice(0, 120)})`);
        return res.status(400).json({
          error: 'invalid_redirect_uri',
          error_description: `Redirect URI is not on the trusted allowlist: ${String(uri)}`,
        });
      }
    }

    const authMethod = typeof body.token_endpoint_auth_method === 'string'
      ? body.token_endpoint_auth_method
      : 'none';
    if (!['none', 'client_secret_post', 'client_secret_basic'].includes(authMethod)) {
      logOAuth('register -> 400 invalid_client_metadata');
      return res.status(400).json({
        error: 'invalid_client_metadata',
        error_description: 'Unsupported token_endpoint_auth_method.',
      });
    }

    const clientId = 'dcr-' + randomBytes(12).toString('hex');
    const clientName = typeof body.client_name === 'string' && body.client_name.trim()
      ? body.client_name.trim().slice(0, 100)
      : 'Gemini MCP Client';
    const rawSecret = authMethod === 'none' ? undefined : randomBytes(32).toString('base64url');
    const issuedAt = Math.floor(Date.now() / 1000);

    store.addClient({
      client_id: clientId,
      client_secret_hash: rawSecret ? sha256Hex(rawSecret) : null,
      client_name: clientName,
      redirect_uris: [...new Set(redirectUris)],
      token_endpoint_auth_method: authMethod,
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      client_id_issued_at: issuedAt,
    });

    logOAuth(`register -> 201 client=${clientId} auth=${authMethod}`);
    const response = {
      client_id: clientId,
      ...(rawSecret ? { client_secret: rawSecret, client_secret_expires_at: 0 } : {}),
      client_id_issued_at: issuedAt,
      client_name: clientName,
      redirect_uris: [...new Set(redirectUris)],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: authMethod,
    };
    return res.status(201).json(response);
  });

  // OAuth 2.1 Authorization Endpoint (GET displays Owner Pairing Passcode form)
  router.get('/oauth/authorize', (req, res) => {
    pruneMaps();
    setHtmlSecurityHeaders(res);

    const {
      response_type: responseType,
      client_id: clientId,
      redirect_uri: redirectUri,
      state,
      code_challenge: codeChallenge,
      code_challenge_method: codeChallengeMethod,
      scope,
      resource,
    } = req.query;

    const client = resolveClient(typeof clientId === 'string' ? clientId : '');
    if (!client) {
      logOAuth(`authorize GET -> 400 unknown_client (${String(clientId || '')})`);
      return res.status(400).send(renderSimpleErrorHtml('Unknown OAuth Client', 'The requested client_id is not registered.'));
    }
    if (typeof redirectUri !== 'string' || !isRedirectAllowedForClient(client, redirectUri)) {
      logOAuth(`authorize GET -> 400 invalid_redirect_uri (client=${client.client_id})`);
      return res.status(400).send(renderSimpleErrorHtml('Invalid Redirect URI', 'The redirect_uri is missing or not allowed for this client.'));
    }
    if (responseType !== 'code') {
      logOAuth(`authorize GET -> 400 unsupported_response_type (client=${client.client_id})`);
      return res.status(400).send(renderSimpleErrorHtml('Unsupported Response Type', 'Only response_type=code is supported.'));
    }
    if (client.token_endpoint_auth_method === 'none' && (typeof codeChallenge !== 'string' || !codeChallenge)) {
      logOAuth(`authorize GET -> 400 pkce_required (client=${client.client_id})`);
      return res.status(400).send(renderSimpleErrorHtml('PKCE Required', 'Public OAuth clients must provide a code_challenge.'));
    }
    if (codeChallenge && codeChallengeMethod !== 'S256') {
      logOAuth(`authorize GET -> 400 invalid_pkce_method (client=${client.client_id})`);
      return res.status(400).send(renderSimpleErrorHtml('Invalid PKCE Method', 'Only code_challenge_method=S256 is supported.'));
    }

    while (pendingConsents.size >= 200) {
      pendingConsents.delete(pendingConsents.keys().next().value);
    }

    const csrfToken = randomBytes(24).toString('base64url');
    const resolvedScope = typeof scope === 'string' && scope.trim() ? scope.trim() : SCOPE;
    pendingConsents.set(csrfToken, {
      clientId: client.client_id,
      clientName: client.client_name,
      redirectUri,
      state: typeof state === 'string' ? state : undefined,
      codeChallenge: typeof codeChallenge === 'string' ? codeChallenge : undefined,
      codeChallengeMethod: typeof codeChallengeMethod === 'string' ? codeChallengeMethod : undefined,
      scope: resolvedScope,
      resource: typeof resource === 'string' ? resource : `${config.publicBaseUrl}/mcp`,
      expiresAt: Date.now() + CONSENT_TTL_MS,
    });

    const parsedRedirect = new URL(redirectUri);
    logOAuth(`authorize GET -> 200 client=${client.client_id} redirect=${parsedRedirect.origin}${parsedRedirect.pathname}`);
    return res.status(200).send(renderConsentHtml({
      csrfToken,
      clientName: client.client_name,
      redirectHost: parsedRedirect.host,
      scope: resolvedScope,
    }));
  });

  // OAuth 2.1 Authorization Endpoint (POST validates Owner Pairing Passcode)
  router.post('/oauth/authorize', (req, res) => {
    pruneMaps();
    setHtmlSecurityHeaders(res);

    const csrfToken = typeof req.body?.csrf_token === 'string' ? req.body.csrf_token : '';
    const consent = pendingConsents.get(csrfToken);
    pendingConsents.delete(csrfToken);

    if (!consent || consent.expiresAt <= Date.now()) {
      logOAuth('authorize POST -> 400 session_expired');
      return res.status(400).send(renderSimpleErrorHtml('Session Expired', 'This authorization form expired or was already submitted. Start the connection again in Gemini.'));
    }

    const redirectWithParams = (params) => {
      const target = new URL(consent.redirectUri);
      for (const [k, v] of Object.entries(params)) {
        if (v !== undefined && v !== null) target.searchParams.set(k, String(v));
      }
      const targetUrl = target.toString();
      const outcome = params.code ? 'approved' : (params.error || 'redirect');
      logOAuth(`authorize POST ${outcome} -> ${target.origin}${target.pathname} (client=${consent.clientId})`);
      return res.status(200).type('html').send(
        renderRedirectHtml({ targetUrl, outcome }),
      );
    };

    if (req.body?.decision === 'deny') {
      return redirectWithParams({
        error: 'access_denied',
        error_description: 'The PC owner denied authorization.',
        ...(consent.state !== undefined ? { state: consent.state } : {}),
      });
    }

    const ip = clientIp(req);
    if (authFailLimiter.isLimited(ip)) {
      logOAuth(`authorize POST -> 429 rate_limited (client=${consent.clientId})`);
      return res.status(429).send(renderSimpleErrorHtml('Too Many Attempts', 'Too many incorrect pairing passcodes. Wait 15 minutes before retrying.'));
    }

    const submitted = typeof req.body?.passcode === 'string' ? req.body.passcode.trim() : '';
    if (!constantTimeEqual(submitted, config.ownerPairingCode)) {
      authFailLimiter.record(ip);
      const nextCsrf = randomBytes(24).toString('base64url');
      pendingConsents.set(nextCsrf, {
        ...consent,
        expiresAt: Date.now() + CONSENT_TTL_MS,
      });
      logOAuth(`authorize POST -> 403 invalid_passcode (client=${consent.clientId})`);
      return res.status(403).send(renderConsentHtml({
        csrfToken: nextCsrf,
        clientName: consent.clientName,
        redirectHost: new URL(consent.redirectUri).host,
        scope: consent.scope,
        errorMessage: 'Incorrect Owner Pairing Passcode. Check your terminal banner and try again.',
      }));
    }

    authFailLimiter.reset(ip);
    const code = randomBytes(24).toString('base64url');
    authCodes.set(code, {
      clientId: consent.clientId,
      redirectUri: consent.redirectUri,
      codeChallenge: consent.codeChallenge,
      codeChallengeMethod: consent.codeChallengeMethod,
      scope: consent.scope,
      resource: consent.resource,
      expiresAt: Date.now() + AUTH_CODE_TTL_MS,
    });

    return redirectWithParams({
      code,
      ...(consent.state !== undefined ? { state: consent.state } : {}),
    });
  });

  // OAuth 2.1 Token Endpoint
  router.post('/oauth/token', (req, res) => {
    pruneMaps();
    res.set({
      'Cache-Control': 'no-store',
      Pragma: 'no-cache',
    });

    const grantType = req.body?.grant_type;
    const auth = extractClientAuth(req);
    if (auth.error) {
      logOAuth(`token grant=${String(grantType || 'unknown')} client=unknown -> 400 invalid_request`);
      return res.status(400).json({ error: 'invalid_request', error_description: auth.error });
    }

    const clientLogId = auth.clientId || 'unknown';
    const client = resolveClient(auth.clientId || '');

    const verifyConfidentialSecret = (resolvedClient) => {
      if (!resolvedClient) return false;
      if (resolvedClient.token_endpoint_auth_method === 'none') return true;
      if (typeof auth.clientSecret !== 'string' || !auth.clientSecret) return false;
      return constantTimeEqual(sha256Hex(auth.clientSecret), resolvedClient.client_secret_hash);
    };

    if (grantType === 'authorization_code') {
      const code = typeof req.body?.code === 'string' ? req.body.code : '';
      const entry = authCodes.get(code);
      authCodes.delete(code);

      if (!entry || entry.expiresAt <= Date.now()) {
        logOAuth(`token grant=authorization_code client=${clientLogId} -> 400 invalid_grant`);
        return res.status(400).json({
          error: 'invalid_grant',
          error_description: 'Authorization code is invalid, expired, or already used.',
        });
      }

      const effectiveClient = client || resolveClient(entry.clientId);
      if (!client || client.client_id !== entry.clientId) {
        logOAuth(`token grant=authorization_code client=${clientLogId} -> 401 invalid_client`);
        return res.status(401).json({
          error: 'invalid_client',
          error_description: 'Client authentication failed or client_id does not match code.',
        });
      }
      if (!verifyConfidentialSecret(effectiveClient)) {
        logOAuth(`token grant=authorization_code client=${client.client_id} -> 401 invalid_secret`);
        return res.status(401).json({
          error: 'invalid_client',
          error_description: 'Invalid client_secret.',
        });
      }

      const redirectUri = typeof req.body?.redirect_uri === 'string' ? req.body.redirect_uri : '';
      if (redirectUri !== entry.redirectUri) {
        logOAuth(`token grant=authorization_code client=${client.client_id} -> 400 redirect_uri_mismatch`);
        return res.status(400).json({
          error: 'invalid_grant',
          error_description: 'redirect_uri mismatch.',
        });
      }

      if (entry.codeChallenge) {
        const verifier = typeof req.body?.code_verifier === 'string' ? req.body.code_verifier : '';
        if (!verifier || !constantTimeEqual(sha256Base64Url(verifier), entry.codeChallenge)) {
          logOAuth(`token grant=authorization_code client=${client.client_id} -> 400 pkce_failed`);
          return res.status(400).json({
            error: 'invalid_grant',
            error_description: 'PKCE code_verifier verification failed.',
          });
        }
      }

      const accessToken = randomBytes(32).toString('base64url');
      const refreshToken = randomBytes(32).toString('base64url');
      store.saveTokens({
        accessToken,
        refreshToken,
        clientId: entry.clientId,
        scope: entry.scope,
        resource: entry.resource,
      });

      logOAuth(`token grant=authorization_code client=${entry.clientId} -> 200`);
      return res.status(200).json({
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: Math.floor(ACCESS_TTL_MS / 1000),
        refresh_token: refreshToken,
        scope: entry.scope,
      });
    }

    if (grantType === 'refresh_token') {
      const rawRefresh = typeof req.body?.refresh_token === 'string' ? req.body.refresh_token : '';
      const refreshEntry = store.findRefreshToken(rawRefresh);
      if (!refreshEntry) {
        logOAuth(`token grant=refresh_token client=${clientLogId} -> 400 invalid_grant`);
        return res.status(400).json({
          error: 'invalid_grant',
          error_description: 'Refresh token is invalid or expired.',
        });
      }

      const tokenClient = resolveClient(refreshEntry.clientId);
      if (!tokenClient) {
        logOAuth(`token grant=refresh_token client=${refreshEntry.clientId} -> 401 unknown_client`);
        return res.status(401).json({ error: 'invalid_client', error_description: 'Unknown client.' });
      }
      if (auth.clientId && auth.clientId !== tokenClient.client_id) {
        logOAuth(`token grant=refresh_token client=${clientLogId} -> 401 client_id_mismatch`);
        return res.status(401).json({ error: 'invalid_client', error_description: 'client_id mismatch.' });
      }
      if (tokenClient.token_endpoint_auth_method !== 'none' && !verifyConfidentialSecret(tokenClient)) {
        logOAuth(`token grant=refresh_token client=${tokenClient.client_id} -> 401 invalid_secret`);
        return res.status(401).json({ error: 'invalid_client', error_description: 'Invalid client_secret.' });
      }

      const accessToken = randomBytes(32).toString('base64url');
      store.saveTokens({
        accessToken,
        refreshToken: null,
        clientId: refreshEntry.clientId,
        scope: refreshEntry.scope,
        resource: refreshEntry.resource,
      });

      logOAuth(`token grant=refresh_token client=${refreshEntry.clientId} -> 200`);
      // Return the same refresh token so clients that keep only the first
      // refresh token (like Gemini Custom Apps) survive repeated refreshes.
      return res.status(200).json({
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: Math.floor(ACCESS_TTL_MS / 1000),
        refresh_token: rawRefresh,
        scope: refreshEntry.scope,
      });
    }

    logOAuth(`token grant=${String(grantType || 'unknown')} client=${clientLogId} -> 400 unsupported_grant_type`);
    return res.status(400).json({
      error: 'unsupported_grant_type',
      error_description: 'Supported grant_types: authorization_code, refresh_token.',
    });
  });

  // RFC 7009 Token Revocation
  router.post('/oauth/revoke', (req, res) => {
    const token = typeof req.body?.token === 'string' ? req.body.token : '';
    if (token) store.revokeToken(token);
    res.status(200).json({});
  });

  const requireAuth = (req, res, next) => {
    const header = req.headers.authorization;
    const token = typeof header === 'string' && header.toLowerCase().startsWith('bearer ')
      ? header.slice(7).trim()
      : '';

    if (token && (constantTimeEqual(token, config.bearerToken) || store.findAccessToken(token))) {
      req.auth = {
        token,
        clientId: constantTimeEqual(token, config.bearerToken) ? 'static-bearer' : store.findAccessToken(token).clientId,
        scopes: [SCOPE],
      };
      return next();
    }

    res.set(
      'WWW-Authenticate',
      `Bearer resource_metadata="${config.publicBaseUrl}/.well-known/oauth-protected-resource"`,
    );
    return res.status(401).json({
      error: 'unauthorized',
      error_description: 'Valid Bearer or OAuth 2.1 access token required.',
    });
  };

  return { router, requireAuth, store };
}
