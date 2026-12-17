import http from 'node:http';
import { loadConfig } from './config.mjs';
import { DesktopBridge } from './bridge.mjs';
import { createApp } from './mcp-server.mjs';

const config = loadConfig();
const bridge = new DesktopBridge({ permissionMode: 'standalone' });
await bridge.prepare();

const app = createApp({ config, bridge });
const server = http.createServer(app);

await new Promise((resolve, reject) => {
  server.once('error', reject);
  server.listen(config.port, '127.0.0.1', resolve);
});

process.stderr.write(
  `[mcp-bridge] listening on http://127.0.0.1:${config.port}/mcp (public=${config.publicBaseUrl}/mcp)\n`,
);

let shuttingDown = false;
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  process.stderr.write(`[mcp-bridge] shutting down (${signal})...\n`);
  await new Promise((resolve) => server.close(() => resolve()));
  try {
    await bridge.close();
    process.exit(0);
  } catch (err) {
    process.stderr.write(`[mcp-bridge] close failed: ${err?.message || err}\n`);
    process.exit(1);
  }
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
