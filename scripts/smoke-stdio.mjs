#!/usr/bin/env node
// Spawns the built stdio server (dist/index.js) against a local mock Jamf Pro
// and checks tools/list, tier defaults, and one real tool round-trip.
// Usage: npm run build && npm run smoke:stdio
import { createServer } from 'node:http';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const MOCK_CLIENT_SECRET = 'smoke-client-secret-not-real-41c2';

const jamf = createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  res.setHeader('Content-Type', 'application/json');
  if (req.method === 'POST' && url.pathname === '/api/oauth/token') {
    res.end(JSON.stringify({ access_token: 'smoke-token', expires_in: 300 }));
  } else if (req.method === 'GET' && url.pathname === '/api/v4/computers-inventory') {
    res.end(JSON.stringify({ totalCount: 1, results: [{ id: '1', general: { name: 'MBP-SMOKE' } }] }));
  } else {
    res.statusCode = 404;
    res.end('{}');
  }
});
await new Promise((resolve) => jamf.listen(0, '127.0.0.1', resolve));
const { port } = jamf.address();

function fail(message) {
  console.error(`smoke-stdio: FAIL - ${message}`);
  process.exitCode = 1;
}

const transport = new StdioClientTransport({
  command: process.execPath,
  args: ['dist/index.js'],
  env: {
    PATH: process.env.PATH ?? '',
    LOG_LEVEL: 'error',
    JAMF_BASE_URL: `http://127.0.0.1:${port}`,
    JAMF_CLIENT_ID: 'smoke-client',
    JAMF_CLIENT_SECRET: MOCK_CLIENT_SECRET,
    JAMF_ALLOW_PRIVATE_BASE_URL: '1',
  },
});
const client = new Client({ name: 'smoke', version: '0.0.0' });

try {
  await client.connect(transport);
  const { tools } = await client.listTools();
  const names = tools.map((t) => t.name);
  if (tools.length !== 32) fail(`expected 32 default tools, got ${tools.length}`);
  if (names.some((n) => /wipe|delete|unmanage|lock_|api_role/.test(n))) fail('admin tools are exposed by default');
  if (!names.includes('jamf_backup_check')) fail('jamf_backup_check missing');

  const result = await client.callTool({ name: 'jamf_search_computers', arguments: { name: 'MBP-*' } });
  const text = result.content?.[0]?.text ?? '';
  if (result.isError || !text.includes('MBP-SMOKE')) fail(`tool call did not round-trip: ${text.slice(0, 200)}`);
  if (text.includes(MOCK_CLIENT_SECRET)) fail('client secret leaked into output');

  const unknown = await client.callTool({ name: 'jamf_wipe_computer', arguments: { id: '1', confirm: true } });
  if (!unknown.isError) fail('admin tool callable without JAMF_TOOL_TIERS=admin');

  if (!process.exitCode) console.log(`smoke-stdio: OK (${tools.length} tools, round-trip via mock Jamf on :${port})`);
} catch (err) {
  fail(err instanceof Error ? err.message : String(err));
} finally {
  await client.close().catch(() => {});
  jamf.close();
}
