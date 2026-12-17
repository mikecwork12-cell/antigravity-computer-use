import express from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
import { VERSION } from './bridge.mjs';
import { createOAuthSystem } from './oauth.mjs';

const SERVER_INSTRUCTIONS = [
  'Antigravity Computer Use controls a real Windows desktop via the local native guardian.',
  'Always call get_screen_state (or list_windows) before acting.',
  'Prefer accessibility-tree targets (index or exact name/role/automation_id) over pixel (x,y) coordinates.',
  'Every action consumes its one-use observation_id and returns a fresh frame and screenshot.',
  'Terminals and code editors are click-only; password managers, UAC, and security tools are blocked.',
  'If any reply reports stopped_by_human: true or control_stopped (user pressed Esc), stop immediately and wait for the user.',
].join(' ');

const observeFields = {
  include_screenshot: z.boolean().optional().describe('Capture post-action JPEG screenshot (default: true).'),
  max_width: z.number().int().min(100).max(1400).optional().describe('Max screenshot width in pixels (default: 1280).'),
  query: z.string().optional().describe('Filter accessibility tree nodes by substring match.'),
  max_nodes: z.number().int().min(1).max(500).optional().describe('Max accessibility tree rows to return (1-500).'),
  settle_ms: z.number().int().min(0).max(2000).optional().describe('Wait up to 2000 ms for animations before capturing.'),
};

const targetFields = {
  hwnd: z.number().int().positive().describe('Target window handle from list_windows or get_screen_state.'),
  observation_id: z.string().min(1).describe('Single-use observation_id from the most recent snapshot/action on this window.'),
  index: z.number().int().nonnegative().optional().describe('Accessibility element index from tree (preferred).'),
  name: z.string().min(1).max(1000).optional().describe('Exact accessibility element name from current observation.'),
  role: z.string().min(1).max(1000).optional().describe('Exact accessibility role (combine with name if needed).'),
  automation_id: z.string().min(1).max(1000).optional().describe('Exact UIAutomation ID from current observation.'),
  x: z.number().int().nonnegative().optional().describe('Screenshot X coordinate from the current observation image.'),
  y: z.number().int().nonnegative().optional().describe('Screenshot Y coordinate from the current observation image.'),
  risk: z.enum(['routine', 'sensitive']).optional().describe('Set "routine" for safe benign actions, or "sensitive" (default) for consequential actions.'),
  reason: z.string().min(1).describe('Short plain-English reason shown in the local guardian HUD/approval prompt.'),
  ...observeFields,
};

function parseHostname(hostHeader) {
  if (typeof hostHeader !== 'string' || !hostHeader.trim()) return '';
  const trimmed = hostHeader.trim().toLowerCase();
  if (trimmed.startsWith('[')) {
    const end = trimmed.indexOf(']');
    return end > 1 ? trimmed.slice(1, end) : '';
  }
  const colon = trimmed.indexOf(':');
  return colon >= 0 ? trimmed.slice(0, colon) : trimmed;
}

export function createMcpServer(bridge) {
  const server = new McpServer(
    { name: 'antigravity-computer-use', version: VERSION },
    { instructions: SERVER_INSTRUCTIONS },
  );

  const reg = (name, title, description, inputSchema, annotations) => {
    server.registerTool(
      name,
      { title, description, inputSchema, annotations },
      async (args) => bridge.invoke(name, args),
    );
  };

  reg(
    'list_windows',
    'List Open Windows',
    'List desktop windows with hwnd, title, process, and safety access tier (full, click, or blocked). Read-only.',
    z.object({
      include_hidden: z.boolean().optional().describe('Include minimized windows and windows on other virtual desktops.'),
    }),
    { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'get_screen_state',
    'Get Screen State',
    'Observe accessibility tree and compressed JPEG screenshot (default 1280px wide). If hwnd is omitted, returns all open windows AND automatically snapshots the foreground non-blocked window (triggering the normal approval card if needed).',
    z.object({
      hwnd: z.number().int().positive().optional().describe('Specific window handle to inspect; omit to list windows and snapshot the active foreground window.'),
      include_screenshot: z.boolean().optional().describe('Include JPEG screenshot (default: true).'),
      max_width: z.number().int().min(100).max(1400).optional().describe('Max screenshot width in pixels (default: 1280).'),
      query: z.string().optional().describe('Filter accessibility tree nodes matching this substring (includes child controls).'),
      max_nodes: z.number().int().min(1).max(500).optional().describe('Max accessibility tree nodes to return (default: 120, max: 500).'),
      settle_ms: z.number().int().min(0).max(2000).optional().describe('Wait up to 2000 ms before observing.'),
      zoom: z.tuple([z.number().int(), z.number().int(), z.number().int(), z.number().int()]).optional().describe('Optional [x, y, width, height] crop in pixels of the last full image (requires hwnd).'),
      reason: z.string().optional().describe('Reason for inspecting this window.'),
    }),
    { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'get_status',
    'Get Controller Status',
    'Read controller state, approved apps, remaining action budget, and whether the human pressed Esc/Stop. Always safe.',
    z.object({}),
    { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'click',
    'Click UI Target',
    'Click an accessibility index, unique exact name/role/automation_id, or screenshot (x, y) pixel. Moves real cursor by default.',
    z.object({
      ...targetFields,
      button: z.enum(['left', 'right', 'middle']).optional().describe('Mouse button (default: left).'),
      clicks: z.number().int().min(1).max(3).optional().describe('Click count 1-3 (default: 1).'),
      physical: z.boolean().optional().describe('Use real pointer movement (default: true; false allows semantic invoke on indexed controls).'),
      park_cursor: z.boolean().optional().describe('Return pointer to its prior position after clicking.'),
    }),
    { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'double_click',
    'Double-Click UI Target',
    'Double-click an accessibility index, unique exact name/role/automation_id, or screenshot (x, y) pixel.',
    z.object({
      ...targetFields,
      button: z.enum(['left', 'right', 'middle']).optional().describe('Mouse button (default: left).'),
      physical: z.boolean().optional().describe('Use real pointer movement (default: true).'),
      park_cursor: z.boolean().optional().describe('Return pointer to its prior position after clicking.'),
    }),
    { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'drag',
    'Drag Mouse',
    'Drag the real cursor between screenshot coordinates from=[x,y] and to=[x,y], or trace a smooth curve via points=[[x,y],...].',
    z.object({
      hwnd: targetFields.hwnd,
      observation_id: targetFields.observation_id,
      from: z.tuple([z.number().int(), z.number().int()]).optional().describe('Start [x, y] in screenshot pixels.'),
      to: z.tuple([z.number().int(), z.number().int()]).optional().describe('End [x, y] in screenshot pixels.'),
      points: z.array(z.tuple([z.number().int(), z.number().int()])).min(2).max(400).optional().describe('2-400 [x, y] points for a continuous curve stroke.'),
      steps: z.number().int().min(2).max(120).optional().describe('Interpolation steps for straight drag (2-120).'),
      button: z.enum(['left', 'right', 'middle']).optional().describe('Mouse button to hold during drag.'),
      risk: targetFields.risk,
      reason: targetFields.reason,
      ...observeFields,
    }),
    { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'type_text',
    'Type Text',
    'Type up to 400 characters into the focused or targeted element. Blocked on click-only terminals/IDEs; use paste_text for longer text.',
    z.object({
      ...targetFields,
      text: z.string().max(400).describe('Text to type (max 400 UTF-16 code units).'),
    }),
    { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'paste_text',
    'Paste Text via Clipboard',
    'Temporarily paste up to 20,000 characters into an observed editor and restore prior clipboard contents. Always prompts local confirmation.',
    z.object({
      ...targetFields,
      text: z.string().max(20000).describe('Text to paste (max 20,000 characters).'),
    }),
    { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'set_value',
    'Set Accessible Field Value',
    'Set an observed accessible control (by index or exact name/role/automation_id) to an exact text string or numeric value.',
    z.object({
      hwnd: targetFields.hwnd,
      observation_id: targetFields.observation_id,
      index: targetFields.index,
      name: targetFields.name,
      role: targetFields.role,
      automation_id: targetFields.automation_id,
      text: z.string().optional().describe('String value to write (supply either text or value, not both).'),
      value: z.number().optional().describe('Numeric value to write (supply either text or value, not both).'),
      risk: targetFields.risk,
      reason: targetFields.reason,
      ...observeFields,
    }),
    { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'press_key',
    'Press Key or Shortcut',
    'Press a key or chord (e.g., "ctrl+a", "enter", "tab", "esc"). Shell/Win shortcuts are blocked; sensitive keys prompt local confirmation.',
    z.object({
      hwnd: targetFields.hwnd,
      observation_id: targetFields.observation_id,
      keys: z.string().min(1).describe('Key or chord such as "enter", "tab", "ctrl+a", "ctrl+s".'),
      index: targetFields.index,
      name: targetFields.name,
      role: targetFields.role,
      automation_id: targetFields.automation_id,
      risk: targetFields.risk,
      reason: targetFields.reason,
      ...observeFields,
    }),
    { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'scroll',
    'Scroll Window or Element',
    'Scroll an element or screenshot (x, y) point. Negative amount scrolls down; positive scrolls up.',
    z.object({
      ...targetFields,
      amount: z.number().int().min(-20).max(20).optional().describe('Wheel delta (-20 to 20; negative scrolls down).'),
      horizontal: z.boolean().optional().describe('Scroll horizontally instead of vertically.'),
      into_view: z.boolean().optional().describe('Scroll the targeted accessibility element into view.'),
    }),
    { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'launch_app',
    'Launch Application',
    'Launch a Windows application (.exe path or registered app name like notepad, mspaint, calc, chrome.exe). Always requires local approval.',
    z.object({
      app: z.string().min(1).describe('Executable path or Windows app name (e.g., "calc", "notepad", "mspaint").'),
      args: z.array(z.string()).optional().describe('Optional command-line arguments.'),
      observe: z.boolean().optional().describe('Wait for main window and snapshot it automatically (default: true).'),
      reason: z.string().min(1).describe('Reason for launching this application.'),
    }),
    { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'focus_window',
    'Focus Window',
    'Bring an approved window to the foreground (or restore a minimized window before observing).',
    z.object({
      hwnd: z.number().int().positive().describe('Target window handle.'),
      risk: z.enum(['routine', 'sensitive']).optional().describe('Risk level (default: sensitive).'),
      reason: z.string().min(1).describe('Reason for focusing this window.'),
    }),
    { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'window_state',
    'Change Window State',
    'Minimize, maximize, or restore an approved window using the system window command.',
    z.object({
      hwnd: z.number().int().positive().describe('Target window handle.'),
      state: z.enum(['minimize', 'maximize', 'restore']).describe('Desired window state.'),
      risk: z.enum(['routine', 'sensitive']).optional().describe('Risk level (default: sensitive).'),
      reason: z.string().min(1).describe('Reason for changing window state.'),
      ...observeFields,
    }),
    { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'file_dialog',
    'Fill Open/Save File Dialog',
    'Fill and confirm an already-open native Windows Open/Save file picker on the owner window. Always requires local confirmation.',
    z.object({
      hwnd: targetFields.hwnd,
      observation_id: targetFields.observation_id,
      path: z.string().min(1).describe('Exact target file path to open or save.'),
      action: z.enum(['open', 'save']).optional().describe('Dialog mode ("open" or "save").'),
      entry_method: z.enum(['keyboard', 'clipboard']).optional().describe('Entry mode (use "clipboard" for Unicode/long paths).'),
      reason: targetFields.reason,
      ...observeFields,
    }),
    { readOnlyHint: false, destructiveHint: true, openWorldHint: false },
  );

  reg(
    'wait_for_text',
    'Wait for UI Text',
    'Poll the accessibility tree without sending input until expected text appears (until) or observed text disappears (until_gone).',
    z.object({
      hwnd: z.number().int().positive().describe('Target window handle.'),
      until: z.string().min(1).max(1000).optional().describe('Wait until this text appears in the accessibility tree.'),
      until_gone: z.string().min(1).max(1000).optional().describe('Wait until this currently visible text disappears.'),
      abort_on: z.array(z.string().min(1).max(1000)).min(1).max(8).optional().describe('Stop early if any failure label appears.'),
      timeout_ms: z.number().int().min(100).max(30000).optional().describe('Timeout in ms (100-30000).'),
      query: z.string().optional().describe('Optional tree query filter (omit if using abort_on).'),
      include_screenshot: z.boolean().optional().describe('Include screenshot in final result (default: true).'),
      reason: z.string().min(1).describe('Reason for waiting.'),
    }),
    { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'run_batch',
    'Run Sequential Action Batch',
    'Execute 1 to 8 predictable steps (kind: click, type, paste, set_value, key, scroll, drag, focus, wait, etc.) sequentially on one window, stopping on first failure.',
    z.object({
      hwnd: z.number().int().positive().describe('Owner window handle.'),
      observation_id: z.string().min(1).describe('Fresh single-use observation_id for the first step.'),
      steps: z.array(z.object({
        kind: z.string().min(1).describe('Step operation name without "computer_" prefix (e.g., "click", "type", "key", "wait").'),
        optional: z.boolean().optional().describe('Skip step if target is missing/obscured before input.'),
      }).passthrough()).min(1).max(8).describe('1 to 8 sequential step objects.'),
      images: z.enum(['last', 'all']).optional().describe('Return screenshot for "last" step only (default) or "all" steps.'),
      reason: z.string().min(1).describe('Plain-English batch description.'),
    }),
    { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  );

  reg(
    'stop_session',
    'Emergency Stop Session',
    'Immediately halt desktop input, release held keys, revoke all app approvals, and end the task.',
    z.object({}),
    { readOnlyHint: false, destructiveHint: true, openWorldHint: false },
  );

  reg(
    'end_session',
    'End Session Cleanly',
    'Finish the current desktop task cleanly, dismiss the HUD bar, and preserve session approvals for reuse if resumed.',
    z.object({}),
    { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  );

  return server;
}

export function createApp({ config, bridge }) {
  const app = express();
  app.set('trust proxy', 'loopback');
  app.disable('x-powered-by');

  // DNS-rebinding protection: reject requests whose Host header is not loopback or PUBLIC_BASE_URL host.
  app.use((req, res, next) => {
    const hostname = parseHostname(req.headers.host);
    if (!hostname || !config.allowedHosts.has(hostname)) {
      return res.status(403).json({
        error: 'forbidden_host',
        error_description: 'Host header is not permitted.',
      });
    }
    return next();
  });

  // CORS for browser-based MCP clients / Gemini / MCP Inspector
  app.use((req, res, next) => {
    res.set({
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version',
      'Access-Control-Expose-Headers': 'WWW-Authenticate, Mcp-Session-Id',
    });
    if (req.method === 'OPTIONS') return res.status(204).end();
    return next();
  });

  app.use(express.json({ limit: '4mb' }));
  app.use(express.urlencoded({ extended: false }));

  const { router: oauthRouter, requireAuth } = createOAuthSystem(config);
  app.use(oauthRouter);

  app.get('/health', (_req, res) => {
    res.status(200).json({
      ok: true,
      service: 'antigravity-computer-use-mcp-bridge',
      version: VERSION,
      ...(process.env.MCP_BOOT_ID ? { boot_id: process.env.MCP_BOOT_ID } : {}),
    });
  });

  app.post('/mcp', requireAuth, async (req, res) => {
    const mcpServer = createMcpServer(bridge);
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });

    res.on('close', () => {
      transport.close().catch(() => {});
      mcpServer.close().catch(() => {});
    });

    try {
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (err) {
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: '2.0',
          error: { code: -32603, message: err?.message || 'Internal MCP server error' },
          id: null,
        });
      }
    }
  });

  const methodNotAllowed = (_req, res) => {
    res.set('Allow', 'POST');
    res.status(405).json({
      jsonrpc: '2.0',
      error: { code: -32000, message: 'Method not allowed; use POST /mcp (stateless Streamable HTTP).' },
      id: null,
    });
  };
  app.get('/mcp', requireAuth, methodNotAllowed);
  app.delete('/mcp', requireAuth, methodNotAllowed);

  // Convert malformed JSON body parse errors into clean JSON-RPC errors.
  app.use((err, _req, res, next) => {
    if (err?.type === 'entity.parse.failed') {
      return res.status(400).json({
        jsonrpc: '2.0',
        error: { code: -32700, message: 'Parse error: invalid JSON request body' },
        id: null,
      });
    }
    return next(err);
  });

  return app;
}
