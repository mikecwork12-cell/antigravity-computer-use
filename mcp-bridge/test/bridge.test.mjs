import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { createHash } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { testDirectory } from '../../tests/paths.mjs';
import { Runtime } from '../../server/runtime.mjs';
import { classify, TIER } from '../../server/policy.mjs';
import { loadConfig } from '../src/config.mjs';
import { DesktopBridge } from '../src/bridge.mjs';
import { createApp } from '../src/mcp-server.mjs';

// Valid minimal 1x1 JPEG bytes (starts with FF D8 FF E0)
const VALID_JPEG_BASE64 =
  '/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=';

function makeTestEnv(testDir, overrides = {}) {
  return {
    MCP_PORT: '3847',
    PUBLIC_BASE_URL: 'https://test-pc.trycloudflare.com',
    MCP_BRIDGE_DATA_DIR: path.join(testDir, 'bridge-data'),
    ...overrides,
  };
}

class MockGuardian extends EventEmitter {
  constructor() {
    super();
    this.pid = 1111;
    this.initialized = true;
    this.everInitialized = true;
    this.everStarted = true;
    this.stopHotkey = 'Ctrl+Alt+F12';
    this.capabilities = {
      clear_stop: true,
      session_reason: true,
      remembered_approvals: true,
      access_tiers: true,
    };
    this.requiresStopAcknowledgement = false;
    this.prompts = [];
    this.sent = [];
    this.deniedHwnds = new Set();
    this.deniedOps = new Set();
    this.permitSeq = 0;
  }

  async start() {}
  async close() {}

  send(msg) {
    this.sent.push(msg);
    return true;
  }

  async request(msg) {
    if (msg.op === 'show_controls') {
      return { controls_visible: true, state: this.state || 'idle' };
    }
    if (msg.op === 'activate') {
      return { allowed: true };
    }
    if (msg.op === 'capture') {
      return { ok: true };
    }
    if (msg.op === 'avoid_input') {
      return { allowed: true };
    }
    if (msg.op === 'clear_stop') {
      this.state = 'idle';
      return { cleared: true, state: 'idle' };
    }
    return { ok: true };
  }

  async prompt(msg) {
    this.prompts.push(msg);
    if (this.deniedHwnds.has(msg.hwnd) || this.deniedOps.has(msg.action_op)) {
      return { allowed: false, decision: 'denied' };
    }
    return { allowed: true, permit: `permit-${++this.permitSeq}` };
  }
}

function createMockDriver(state) {
  let snapSeq = 0;
  return {
    info: { pid: 2222, hud_avoidance: false },
    epoch: 1,
    holding: null,
    holdReleased: null,
    inputMayBeHeld: false,
    calls: [],
    async start() {},
    async abort() {},
    async stop() {},
    async call(op, args = {}) {
      this.calls.push({ op, args });
      if (op === 'list_apps') {
        const list = state.windows.filter(
          (w) => args.include_hidden === true || (!w.minimized && !w.hidden && !w.other_desktop),
        );
        return { result: { windows: list.map((w) => ({ ...w })) } };
      }
      if (op === 'identity') {
        const win = state.windows.find((w) => w.hwnd === Number(args.hwnd));
        if (!win) {
          throw Object.assign(new Error('Window not found'), { code: 'window_not_found' });
        }
        return {
          result: {
            pid: win.pid,
            started: win.started,
            path: win.path,
            process: win.process,
            title: win.title,
            rect: win.rect,
            class: win.class || 'WindowClass',
          },
        };
      }
      if (op === 'snapshot') {
        const win = state.windows.find((w) => w.hwnd === Number(args.hwnd));
        const nodes = [
          {
            i: 0,
            depth: 0,
            role: 'Window',
            name: win?.title || 'Window',
            rect: win?.rect || [0, 0, 1280, 720],
            patterns: [],
          },
          {
            i: 1,
            depth: 1,
            role: 'Edit',
            name: 'Text Editor',
            aid: 'EditorBox',
            rect: [20, 60, 800, 500],
            text: state.editorText,
            patterns: ['Value'],
          },
          {
            i: 2,
            depth: 1,
            role: 'Button',
            name: 'OK',
            aid: 'OkButton',
            rect: [20, 20, 80, 32],
            patterns: ['Invoke'],
          },
          {
            i: 3,
            depth: 1,
            role: 'Button',
            name: 'Send',
            aid: 'SendButton',
            rect: [120, 20, 80, 32],
            patterns: ['Invoke'],
          },
        ];
        return {
          result: {
            snapshot_id: `snap-${++snapSeq}`,
            hwnd: Number(args.hwnd),
            nodes,
          },
        };
      }
      if (op === 'screenshot') {
        const win = state.windows.find((w) => w.hwnd === Number(args.hwnd));
        const rect = win?.rect || [0, 0, 1280, 720];
        const width = Math.min(args.max_width || 1280, rect[2]);
        const height = Math.max(1, Math.round((rect[3] * width) / rect[2]));
        return {
          result: {
            data: VALID_JPEG_BASE64,
            mime: 'image/jpeg',
            width,
            height,
            source: rect,
            window: rect,
            scale: width / rect[2],
            client: [0, 0, rect[2], rect[3]],
          },
        };
      }
      if (op === 'authorize') {
        const actionOp = args.action_op;
        const actionArgs = args.action_args || {};
        const sensitiveOps = new Set([
          'launch',
          'clipboard',
          'close_window',
          'paste',
          'paste_files',
          'open',
          'file_dialog',
        ]);
        const isSensitive =
          actionArgs.__risk !== 'routine' ||
          sensitiveOps.has(actionOp) ||
          (actionOp === 'click' && actionArgs.index === 3);
        return {
          result: {
            sensitive: isSensitive,
            label: actionArgs.index === 3 ? 'Send' : '',
          },
        };
      }
      if (op === 'type' || op === 'paste' || op === 'set_value') {
        if (typeof args.text === 'string') {
          state.editorText = op === 'type' ? `${state.editorText}${args.text}` : args.text;
        } else if (typeof args.value === 'number') {
          state.editorText = String(args.value);
        }
        return { result: { ok: true, point: [40, 80] } };
      }
      if (op === 'window_state') {
        const win = state.windows.find((w) => w.hwnd === Number(args.hwnd));
        const before = win?.minimized ? 'minimized' : 'normal';
        if (win) win.minimized = args.state === 'minimize';
        return { result: { state_before: before, state: args.state === 'minimize' ? 'minimized' : args.state, matched: true } };
      }
      if (op === 'focus') {
        for (const w of state.windows) {
          w.foreground = w.hwnd === Number(args.hwnd);
          if (w.foreground) w.minimized = false;
        }
        return { result: { ok: true } };
      }
      return { result: { ok: true, point: args.point || [60, 36] } };
    },
  };
}

class TestRuntime extends Runtime {
  constructor(opts) {
    super({ ...opts, latchFile: null, taskFile: null });
    this._stateFixture = opts.stateFixture;
  }

  status() {
    return {
      ...this.taskInfo(),
      state: this.state,
      task_open: this.taskOpen === true,
      recovered_task: false,
      remaining_actions: this.remaining,
      approved_apps: [...this.grants.values()].map((w) => ({
        pid: w.pid,
        path: w.path,
        tier: w.tier,
      })),
      runtime: 'native-windows',
      build_version: '2.0.3',
      build_id: 'test-build',
      control_reason: this.lastControlReason,
      ...(this.state === 'stopped' && this.lastControlReason === 'escape'
        ? { stopped_by_human: true }
        : {}),
    };
  }

  async launch(args) {
    this.beginTask();
    this.check();
    const normalized = String(args.app || '').toLowerCase();
    const exePath = `C:\\Windows\\System32\\${normalized.endsWith('.exe') ? normalized : normalized + '.exe'}`;
    if (classify({ process: path.basename(exePath), path: exePath }).tier === TIER.BLOCKED) {
      throw Object.assign(new Error('Cannot launch a protected application.'), {
        code: 'protected_app',
      });
    }
    const prompt = await this.guardian.prompt({
      kind: 'action',
      action_op: 'launch',
      args: { app: exePath, args: args.args || [] },
      message: `Open ${exePath}?`,
    });
    if (!prompt.allowed) {
      throw Object.assign(new Error('Human denied application launch.'), {
        code: 'permission_denied',
      });
    }
    const launched = {
      hwnd: 404,
      pid: 3004,
      started: '200',
      title: 'Calculator',
      process: path.basename(exePath),
      path: exePath,
      rect: [120, 120, 400, 520],
      foreground: true,
      minimized: false,
      hidden: false,
      other_desktop: false,
      fullscreen: false,
    };
    this._stateFixture.windows.push(launched);
    if (args.observe === false) {
      return { pid: launched.pid, launched: true };
    }
    const observed = await this.observe({ hwnd: launched.hwnd, reason: args.reason, max_width: 1280 });
    return { ...observed, result: { pid: launched.pid, launched: true }, input_completed: true };
  }
}

async function startTestServer(t, { envOverrides = {}, rateLimits } = {}) {
  const dir = fs.mkdtempSync(path.join(testDirectory('mcp-bridge-e2e'), 'run-'));
  const prevDataDir = process.env.AGCU_DATA_DIR;
  process.env.AGCU_DATA_DIR = path.join(dir, 'runtime-data');

  const stateFixture = {
    editorText: 'Initial text',
    windows: [
      {
        hwnd: 101,
        pid: 3001,
        started: '100',
        title: 'Untitled - Notepad',
        process: 'notepad.exe',
        path: 'C:\\Windows\\System32\\notepad.exe',
        rect: [0, 0, 1920, 1080],
        foreground: true,
        minimized: false,
        hidden: false,
        other_desktop: false,
        fullscreen: false,
      },
      {
        hwnd: 202,
        pid: 3002,
        started: '100',
        title: 'Windows PowerShell',
        process: 'WindowsTerminal.exe',
        path: 'C:\\Program Files\\WindowsApps\\WindowsTerminal.exe',
        class: 'CASCADIA_HOSTING_WINDOW_CLASS',
        rect: [50, 50, 1000, 600],
        foreground: false,
        minimized: false,
        hidden: false,
        other_desktop: false,
        fullscreen: false,
      },
      {
        hwnd: 303,
        pid: 3003,
        started: '100',
        title: '1Password',
        process: '1Password.exe',
        path: 'C:\\Program Files\\1Password\\1Password.exe',
        rect: [100, 100, 900, 600],
        foreground: false,
        minimized: false,
        hidden: false,
        other_desktop: false,
        fullscreen: false,
      },
    ],
  };

  const guardian = new MockGuardian();
  const driver = createMockDriver(stateFixture);
  const sessions = {
    register() {},
    close() {},
    async withInput(_op, _target, execute) {
      return execute();
    },
  };
  const runtime = new TestRuntime({ driver, guardian, sessions, stateFixture });
  const bridge = new DesktopBridge({ runtime });
  const config = loadConfig({
    dataDir: path.join(dir, 'bridge-data'),
    env: makeTestEnv(dir, envOverrides),
    rateLimits,
  });

  const app = createApp({ config, bridge });
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  t.after(async () => {
    await new Promise((resolve) => server.close(() => resolve()));
    await bridge.close();
    if (prevDataDir === undefined) delete process.env.AGCU_DATA_DIR;
    else process.env.AGCU_DATA_DIR = prevDataDir;
    fs.rmSync(dir, { recursive: true, force: true });
  });

  return { baseUrl, config, bridge, runtime, guardian, driver, stateFixture, dir };
}

test('health, DNS-rebinding Host guard, 401 discovery, and RFC 9728/8414 metadata', async (t) => {
  const prevBootId = process.env.MCP_BOOT_ID;
  process.env.MCP_BOOT_ID = 'test-boot-123';
  t.after(() => {
    if (prevBootId === undefined) delete process.env.MCP_BOOT_ID;
    else process.env.MCP_BOOT_ID = prevBootId;
  });

  const { baseUrl, config } = await startTestServer(t);

  const health = await fetch(`${baseUrl}/health`);
  assert.equal(health.status, 200);
  const healthJson = await health.json();
  assert.equal(healthJson.ok, true);
  assert.equal(healthJson.boot_id, 'test-boot-123');
  assert(!JSON.stringify(healthJson).includes(config.bearerToken));

  // Unauthenticated /mcp must reject with 401 + RFC 9728 resource_metadata
  const unauth = await fetch(`${baseUrl}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  });
  assert.equal(unauth.status, 401);
  const wwwAuth = unauth.headers.get('www-authenticate') || '';
  assert.match(wwwAuth, /Bearer resource_metadata="https:\/\/test-pc\.trycloudflare\.com\/\.well-known\/oauth-protected-resource"/);

  // DNS rebinding Host check rejects unknown Host header
  const badHost = await new Promise((resolve, reject) => {
    const u = new URL(baseUrl);
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: '/health',
        method: 'GET',
        headers: { Host: 'evil.attacker.example' },
      },
      (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode));
      },
    );
    req.on('error', reject);
    req.end();
  });
  assert.equal(badHost, 403);

  // Discovery endpoints
  const prm = await (await fetch(`${baseUrl}/.well-known/oauth-protected-resource`)).json();
  assert.equal(prm.resource, 'https://test-pc.trycloudflare.com/mcp');
  assert.deepEqual(prm.authorization_servers, ['https://test-pc.trycloudflare.com']);

  const prmScoped = await (await fetch(`${baseUrl}/.well-known/oauth-protected-resource/mcp`)).json();
  assert.equal(prmScoped.resource, 'https://test-pc.trycloudflare.com/mcp');

  const asMeta = await (await fetch(`${baseUrl}/.well-known/oauth-authorization-server`)).json();
  assert.equal(asMeta.registration_endpoint, 'https://test-pc.trycloudflare.com/oauth/register');
  assert.deepEqual(asMeta.code_challenge_methods_supported, ['S256']);
});

test('OAuth 2.1 DCR, redirect URI allowlist, Owner Pairing Passcode, PKCE S256, stable refresh token, and static client', async (t) => {
  const { baseUrl, config, dir } = await startTestServer(t);

  // 1. Untrusted redirect_uri is rejected
  const badReg = await fetch(`${baseUrl}/oauth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_name: 'Evil Client',
      redirect_uris: ['https://evil.example/callback'],
    }),
  });
  assert.equal(badReg.status, 400);
  const badRegJson = await badReg.json();
  assert.equal(badRegJson.error, 'invalid_redirect_uri');

  // 2. Trusted Gemini redirect_uri succeeds
  const redirectUri = 'https://oauth-redirect.googleusercontent.com/r/gemini-test';
  const regRes = await fetch(`${baseUrl}/oauth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_name: 'Gemini Custom App',
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: 'none',
    }),
  });
  assert.equal(regRes.status, 201);
  const dcrClient = await regRes.json();
  assert.ok(dcrClient.client_id.startsWith('dcr-'));

  // Verify raw tokens/secrets are never persisted unhashed on disk
  const oauthStateFile = path.join(dir, 'bridge-data', 'oauth-state.json');
  assert.ok(fs.existsSync(oauthStateFile));

  // 3. PKCE S256 setup + /oauth/authorize consent page
  const codeVerifier = 'verifier_' + 'a'.repeat(48);
  const codeChallenge = createHash('sha256').update(codeVerifier).digest('base64url');
  const authUrl = new URL(`${baseUrl}/oauth/authorize`);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', dcrClient.client_id);
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('state', 'xyz-state');
  authUrl.searchParams.set('code_challenge', codeChallenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');

  const getAuth = await fetch(authUrl);
  assert.equal(getAuth.status, 200);
  assert.equal(getAuth.headers.get('x-frame-options'), 'DENY');
  assert.equal(getAuth.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(getAuth.headers.get('content-security-policy'), null);
  const html = await getAuth.text();
  const csrfMatch = /name="csrf_token"\s+value="([^"]+)"/.exec(html);
  assert.ok(csrfMatch, 'CSRF token present in consent HTML');
  assert.match(html, /<script>[\s\S]*disabled\s*=\s*true/);

  const extractRedirectUrl = (body) => {
    const linkMatch = /id="continue-link"[^>]*href="([^"]+)"/.exec(body);
    assert.ok(linkMatch, 'Continue to Gemini link present in redirect HTML');
    const decodedUrl = linkMatch[1]
      .replaceAll('&amp;', '&')
      .replaceAll('&#39;', "'")
      .replaceAll('&quot;', '"');
    const metaMatch = /http-equiv="refresh"\s+content="0;url=([^"]+)"/.exec(body);
    assert.ok(metaMatch, 'Meta refresh tag present in redirect HTML');
    assert.equal(metaMatch[1], linkMatch[1]);
    const jsMatch = /window\.location\.replace\(("[^"]+")\);/.exec(body);
    assert.ok(jsMatch, 'JS window.location.replace present in redirect HTML');
    assert.equal(JSON.parse(jsMatch[1].replaceAll('\\u003c', '<')), decodedUrl);
    return new URL(decodedUrl);
  };

  // 4. Wrong pairing passcode returns 403 and issues a fresh CSRF token
  const wrongPost = await fetch(`${baseUrl}/oauth/authorize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      csrf_token: csrfMatch[1],
      passcode: 'WRONG-CODE-0000',
      decision: 'approve',
    }),
    redirect: 'manual',
  });
  assert.equal(wrongPost.status, 403);
  const retryHtml = await wrongPost.text();
  const csrfRetry = /name="csrf_token"\s+value="([^"]+)"/.exec(retryHtml);
  assert.ok(csrfRetry);

  // 5. Correct pairing passcode returns 200 HTML redirect page with auth code
  const okPost = await fetch(`${baseUrl}/oauth/authorize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      csrf_token: csrfRetry[1],
      passcode: config.ownerPairingCode,
      decision: 'approve',
    }),
    redirect: 'manual',
  });
  assert.equal(okPost.status, 200);
  assert.equal(okPost.headers.get('content-security-policy'), null);
  const redirectBody = await okPost.text();
  assert.match(redirectBody, /Continue to Gemini/);
  const location = extractRedirectUrl(redirectBody);
  assert.equal(location.origin + location.pathname, redirectUri);
  assert.equal(location.searchParams.get('state'), 'xyz-state');
  const code = location.searchParams.get('code');
  assert.ok(code);

  // Deny decision also returns 200 HTML redirect with error=access_denied
  const denyGet = await fetch(authUrl);
  const denyCsrf = /name="csrf_token"\s+value="([^"]+)"/.exec(await denyGet.text())[1];
  const denyPost = await fetch(`${baseUrl}/oauth/authorize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      csrf_token: denyCsrf,
      decision: 'deny',
    }),
    redirect: 'manual',
  });
  assert.equal(denyPost.status, 200);
  const denyLocation = extractRedirectUrl(await denyPost.text());
  assert.equal(denyLocation.searchParams.get('error'), 'access_denied');
  assert.equal(denyLocation.searchParams.get('state'), 'xyz-state');

  // 6. Wrong PKCE verifier fails AND consumes single-use code
  const badVerifierToken = await fetch(`${baseUrl}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      client_id: dcrClient.client_id,
      redirect_uri: redirectUri,
      code_verifier: 'wrong-verifier-' + 'b'.repeat(40),
    }),
  });
  assert.equal(badVerifierToken.status, 400);

  // Re-authorize cleanly to test successful token exchange + refresh + revoke
  const getAuth2 = await fetch(authUrl);
  const csrf2 = /name="csrf_token"\s+value="([^"]+)"/.exec(await getAuth2.text())[1];
  const okPost2 = await fetch(`${baseUrl}/oauth/authorize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      csrf_token: csrf2,
      passcode: config.ownerPairingCode,
      decision: 'approve',
    }),
    redirect: 'manual',
  });
  assert.equal(okPost2.status, 200);
  const code2 = extractRedirectUrl(await okPost2.text()).searchParams.get('code');

  const tokenRes = await fetch(`${baseUrl}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: code2,
      client_id: dcrClient.client_id,
      redirect_uri: redirectUri,
      code_verifier: codeVerifier,
    }),
  });
  assert.equal(tokenRes.status, 200);
  const tokens = await tokenRes.json();
  assert.equal(tokens.token_type, 'Bearer');
  assert.ok(tokens.access_token);
  assert.ok(tokens.refresh_token);

  // Persisted oauth-state.json must NOT contain raw tokens
  const rawDisk = fs.readFileSync(oauthStateFile, 'utf8');
  assert.ok(!rawDisk.includes(tokens.access_token));
  assert.ok(!rawDisk.includes(tokens.refresh_token));

  // Refresh token issues new access token while returning the SAME refresh token
  const refreshRes = await fetch(`${baseUrl}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: tokens.refresh_token,
      client_id: dcrClient.client_id,
    }),
  });
  assert.equal(refreshRes.status, 200);
  const refreshed = await refreshRes.json();
  assert.notEqual(refreshed.access_token, tokens.access_token);
  assert.equal(refreshed.refresh_token, tokens.refresh_token);

  // Connect official MCP client with the OAuth access token
  const client = new Client({ name: 'oauth-test-client', version: '1.0.0' });
  const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
    requestInit: { headers: { Authorization: `Bearer ${refreshed.access_token}` } },
  });
  await client.connect(transport);
  const tools = await client.listTools();
  assert.equal(tools.tools.length, 19);
  await client.close();

  // Revoke access token -> subsequent /mcp call returns 401
  const revokeRes = await fetch(`${baseUrl}/oauth/revoke`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ token: refreshed.access_token }),
  });
  assert.equal(revokeRes.status, 200);
  const afterRevoke = await fetch(`${baseUrl}/mcp`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${refreshed.access_token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
  });
  assert.equal(afterRevoke.status, 401);

  // 7. Static pre-registered Client ID + Secret flow (Basic auth)
  const staticAuthUrl = new URL(`${baseUrl}/oauth/authorize`);
  staticAuthUrl.searchParams.set('response_type', 'code');
  staticAuthUrl.searchParams.set('client_id', config.oauthClientId);
  staticAuthUrl.searchParams.set('redirect_uri', redirectUri);
  staticAuthUrl.searchParams.set('state', 'static-flow');

  const staticGet = await fetch(staticAuthUrl);
  assert.equal(staticGet.status, 200);
  const staticCsrf = /name="csrf_token"\s+value="([^"]+)"/.exec(await staticGet.text())[1];
  const staticPost = await fetch(`${baseUrl}/oauth/authorize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      csrf_token: staticCsrf,
      passcode: config.ownerPairingCode,
      decision: 'approve',
    }),
    redirect: 'manual',
  });
  assert.equal(staticPost.status, 200);
  const staticCode = extractRedirectUrl(await staticPost.text()).searchParams.get('code');

  const basicCreds = Buffer.from(
    `${encodeURIComponent(config.oauthClientId)}:${encodeURIComponent(config.oauthClientSecret)}`,
  ).toString('base64');
  const staticTokenRes = await fetch(`${baseUrl}/oauth/token`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${basicCreds}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: staticCode,
      redirect_uri: redirectUri,
    }),
  });
  assert.equal(staticTokenRes.status, 200);
  const staticTokens = await staticTokenRes.json();
  assert.ok(staticTokens.access_token);
});

test('MCP Streamable HTTP tools E2E: observation, actions, safety guards, and Esc kill switch', async (t) => {
  const { baseUrl, config, guardian, driver } = await startTestServer(t);

  const client = new Client({ name: 'gemini-e2e-client', version: '1.0.0' });
  const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
    requestInit: { headers: { Authorization: `Bearer ${config.bearerToken}` } },
  });
  await client.connect(transport);
  t.after(async () => {
    await client.close();
  });

  // 1. Verify all 19 tools are exposed
  const { tools } = await client.listTools();
  const names = tools.map((tool) => tool.name).sort();
  assert.deepEqual(names, [
    'click',
    'double_click',
    'drag',
    'end_session',
    'file_dialog',
    'focus_window',
    'get_screen_state',
    'get_status',
    'launch_app',
    'list_windows',
    'paste_text',
    'press_key',
    'run_batch',
    'scroll',
    'set_value',
    'stop_session',
    'type_text',
    'wait_for_text',
    'window_state',
  ]);

  // 2. list_windows enriches access tiers accurately
  const listedRes = await client.callTool({ name: 'list_windows', arguments: {} });
  const listed = JSON.parse(listedRes.content[0].text);
  const notepadWin = listed.windows.find((w) => w.hwnd === 101);
  const termWin = listed.windows.find((w) => w.hwnd === 202);
  const passWin = listed.windows.find((w) => w.hwnd === 303);
  assert.equal(notepadWin.access, 'full');
  assert.equal(termWin.access, 'click');
  assert.equal(passWin.access, 'blocked');

  // 3. get_screen_state without hwnd auto-snapshots foreground Notepad at <= 1280px JPEG
  const screenRes = await client.callTool({ name: 'get_screen_state', arguments: {} });
  assert.notEqual(screenRes.isError, true);
  const screenJson = JSON.parse(screenRes.content[0].text);
  assert.equal(screenJson.active_window.hwnd, 101);
  assert.equal(screenJson.image.width, 1280);
  assert.ok(screenJson.metadata.observation_id);
  assert.match(screenJson.metadata.tree, /\[1\]\s+Edit "Text Editor"/);
  assert.equal(screenRes.content[1].type, 'image');
  assert.equal(screenRes.content[1].mimeType, 'image/jpeg');
  const jpegBytes = Buffer.from(screenRes.content[1].data, 'base64');
  assert.equal(jpegBytes[0], 0xff);
  assert.equal(jpegBytes[1], 0xd8);
  assert.equal(jpegBytes[2], 0xff);

  // Verify standalone approval card was prompted for Notepad
  assert.ok(guardian.prompts.some((p) => p.kind === 'app' && p.hwnd === 101));

  let frameId = screenJson.metadata.observation_id;

  // 4. Chain all action/observation tools with single-use observation_id
  const typed = await client.callTool({
    name: 'type_text',
    arguments: {
      hwnd: 101,
      observation_id: frameId,
      index: 1,
      text: ' + hello',
      risk: 'routine',
      reason: 'Type greeting in Notepad',
    },
  });
  assert.notEqual(typed.isError, true);
  const typedJson = JSON.parse(typed.content[0].text);
  assert.equal(typedJson.input_completed, true);

  // Consumed observation_id must refuse replay with stale_observation
  const replay = await client.callTool({
    name: 'click',
    arguments: {
      hwnd: 101,
      observation_id: frameId,
      index: 2,
      risk: 'routine',
      reason: 'Replay stale observation',
    },
  });
  assert.equal(replay.isError, true);
  assert.equal(JSON.parse(replay.content[0].text).error.code, 'stale_observation');

  frameId = typedJson.metadata.observation_id;
  const dbl = await client.callTool({
    name: 'double_click',
    arguments: {
      hwnd: 101,
      observation_id: frameId,
      index: 2,
      risk: 'routine',
      reason: 'Double click OK button',
    },
  });
  assert.notEqual(dbl.isError, true);
  assert.equal(driver.calls.findLast((c) => c.op === 'click').args.clicks, 2);
  frameId = JSON.parse(dbl.content[0].text).metadata.observation_id;

  const setVal = await client.callTool({
    name: 'set_value',
    arguments: {
      hwnd: 101,
      observation_id: frameId,
      index: 1,
      text: 'Updated value',
      risk: 'routine',
      reason: 'Set editor text',
    },
  });
  assert.notEqual(setVal.isError, true);
  frameId = JSON.parse(setVal.content[0].text).metadata.observation_id;

  const pasted = await client.callTool({
    name: 'paste_text',
    arguments: {
      hwnd: 101,
      observation_id: frameId,
      index: 1,
      text: 'Pasted block hello',
      reason: 'Paste text via clipboard',
    },
  });
  assert.notEqual(pasted.isError, true);
  assert.ok(guardian.prompts.some((p) => p.action_op === 'paste'));
  frameId = JSON.parse(pasted.content[0].text).metadata.observation_id;

  const keyed = await client.callTool({
    name: 'press_key',
    arguments: {
      hwnd: 101,
      observation_id: frameId,
      keys: 'ctrl+a',
      risk: 'routine',
      reason: 'Select all text',
    },
  });
  assert.notEqual(keyed.isError, true);
  frameId = JSON.parse(keyed.content[0].text).metadata.observation_id;

  const scrolled = await client.callTool({
    name: 'scroll',
    arguments: {
      hwnd: 101,
      observation_id: frameId,
      index: 1,
      amount: -3,
      risk: 'routine',
      reason: 'Scroll down',
    },
  });
  assert.notEqual(scrolled.isError, true);
  frameId = JSON.parse(scrolled.content[0].text).metadata.observation_id;

  const dragged = await client.callTool({
    name: 'drag',
    arguments: {
      hwnd: 101,
      observation_id: frameId,
      from: [100, 100],
      to: [240, 180],
      risk: 'routine',
      reason: 'Drag selection',
    },
  });
  assert.notEqual(dragged.isError, true);
  frameId = JSON.parse(dragged.content[0].text).metadata.observation_id;

  const dialog = await client.callTool({
    name: 'file_dialog',
    arguments: {
      hwnd: 101,
      observation_id: frameId,
      path: 'C:\\Users\\demo\\note.txt',
      action: 'save',
      entry_method: 'clipboard',
      reason: 'Save note',
    },
  });
  assert.notEqual(dialog.isError, true);
  assert.ok(guardian.prompts.some((p) => p.action_op === 'file_dialog'));
  frameId = JSON.parse(dialog.content[0].text).metadata.observation_id;

  const waited = await client.callTool({
    name: 'wait_for_text',
    arguments: {
      hwnd: 101,
      until: 'hello',
      timeout_ms: 2000,
      reason: 'Wait for pasted text',
    },
  });
  assert.notEqual(waited.isError, true);
  frameId = JSON.parse(waited.content[0].text).metadata.observation_id;

  const batch = await client.callTool({
    name: 'run_batch',
    arguments: {
      hwnd: 101,
      observation_id: frameId,
      reason: 'Drag and wait for text',
      steps: [
        { kind: 'drag', from: [100, 100], to: [250, 200], risk: 'routine' },
        { kind: 'wait', until: 'hello', timeout_ms: 2000 },
      ],
    },
  });
  assert.notEqual(batch.isError, true);

  const focused = await client.callTool({
    name: 'focus_window',
    arguments: { hwnd: 101, risk: 'routine', reason: 'Focus Notepad' },
  });
  assert.notEqual(focused.isError, true);

  const winState = await client.callTool({
    name: 'window_state',
    arguments: { hwnd: 101, state: 'maximize', risk: 'routine', reason: 'Maximize Notepad' },
  });
  assert.notEqual(winState.isError, true);

  // 5. Blocked app (1Password) is refused
  const blockedRes = await client.callTool({
    name: 'get_screen_state',
    arguments: { hwnd: 303, reason: 'Try reading password manager' },
  });
  assert.equal(blockedRes.isError, true);
  assert.equal(JSON.parse(blockedRes.content[0].text).error.code, 'protected_app');

  // 6. Click-only terminal (Windows Terminal) refuses type_text but permits left click
  const termSnap = await client.callTool({
    name: 'get_screen_state',
    arguments: { hwnd: 202, reason: 'Inspect terminal' },
  });
  assert.notEqual(termSnap.isError, true);
  const termFrame = JSON.parse(termSnap.content[0].text).metadata.observation_id;

  const termType = await client.callTool({
    name: 'type_text',
    arguments: {
      hwnd: 202,
      observation_id: termFrame,
      index: 1,
      text: 'rm -rf /',
      risk: 'routine',
      reason: 'Try typing into terminal',
    },
  });
  assert.equal(termType.isError, true);
  assert.equal(JSON.parse(termType.content[0].text).error.code, 'app_tier_click');

  // Left click on terminal IS allowed (re-observe because termFrame was consumed by pre-check? Wait: runtime checks tier before requireObservation! Let's verify.)
  const termClick = await client.callTool({
    name: 'click',
    arguments: {
      hwnd: 202,
      observation_id: termFrame,
      index: 2,
      risk: 'routine',
      reason: 'Safe left click on terminal button',
    },
  });
  assert.notEqual(termClick.isError, true);

  // 7. launch_app prompts user and opens Calculator
  const launched = await client.callTool({
    name: 'launch_app',
    arguments: { app: 'calc', reason: 'Smoke test calculator launch' },
  });
  assert.notEqual(launched.isError, true);
  assert.ok(guardian.prompts.some((p) => p.action_op === 'launch'));

  // 8. stop_session and get_status bypass busy lock while normal action refuses with operation_pending
  let releaseHold;
  const holdPromise = new Promise((resolve) => {
    releaseHold = resolve;
  });
  const origCall = driver.call.bind(driver);
  driver.call = async (op, args) => {
    if (op === 'focus') await holdPromise;
    return origCall(op, args);
  };
  const inflight = client.callTool({
    name: 'focus_window',
    arguments: { hwnd: 101, risk: 'routine', reason: 'Hold busy lock' },
  });
  await new Promise((r) => setTimeout(r, 30));

  const concurrent = await client.callTool({ name: 'list_windows', arguments: {} });
  assert.equal(concurrent.isError, true);
  assert.equal(JSON.parse(concurrent.content[0].text).error.code, 'operation_pending');

  const statusDuringBusy = await client.callTool({ name: 'get_status', arguments: {} });
  assert.notEqual(statusDuringBusy.isError, true);

  const stopDuringBusy = await client.callTool({ name: 'stop_session', arguments: {} });
  assert.notEqual(stopDuringBusy.isError, true);

  releaseHold();
  await inflight;

  // 9. Human Esc stop halts computer use and blocks ensureReady() from auto-clearing
  guardian.emit('state', 'stopped', 'escape');
  const afterEsc = await client.callTool({
    name: 'get_screen_state',
    arguments: { hwnd: 101, reason: 'Try acting after Esc' },
  });
  assert.equal(afterEsc.isError, true);
  const afterEscJson = JSON.parse(afterEsc.content[0].text);
  assert.equal(afterEscJson.stopped_by_human, true);
  assert.equal(afterEscJson.error.code, 'control_stopped');

  const statusAfterEsc = await client.callTool({ name: 'get_status', arguments: {} });
  const statusJson = JSON.parse(statusAfterEsc.content[0].text);
  assert.equal(statusJson.state, 'stopped');
  assert.equal(statusJson.stopped_by_human, true);

  // 10. end_session succeeds cleanly
  const ended = await client.callTool({ name: 'end_session', arguments: {} });
  assert.notEqual(ended.isError, true);
});
