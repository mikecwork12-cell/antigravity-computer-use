#!/usr/bin/env node
import { loadConfig } from './config.mjs';

const args = new Set(process.argv.slice(2));
const json = args.has('--json');
const rotate = args.has('--rotate');

const config = loadConfig({ rotate });

const output = {
  ownerPairingCode: config.ownerPairingCode,
  oauthClientId: config.oauthClientId,
  oauthClientSecret: config.oauthClientSecret,
  bearerToken: config.bearerToken,
  dataDir: config.dataDir,
  port: config.port,
  publicBaseUrl: config.publicBaseUrl,
};

if (json) {
  process.stdout.write(JSON.stringify(output) + '\n');
} else {
  console.log('Antigravity Computer Use — MCP Bridge Credentials');
  console.log(`Data directory:       ${output.dataDir}`);
  console.log(`Owner Pairing Code:   ${output.ownerPairingCode}`);
  console.log(`OAuth Client ID:      ${output.oauthClientId}`);
  console.log(`OAuth Client Secret:  ${output.oauthClientSecret}`);
  console.log(`Static Bearer Token:  ${output.bearerToken}`);
}
