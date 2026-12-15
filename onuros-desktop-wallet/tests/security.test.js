const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const server = fs.readFileSync(path.join(__dirname, '../server.js'), 'utf8');

test('desktop bridge binds only to loopback', () => {
  assert.match(server, /server\.listen\(PORT, '127\.0\.0\.1'/);
});

test('desktop bridge does not grant wildcard CORS', () => {
  assert.doesNotMatch(server, /Access-Control-Allow-Origin/);
  assert.match(server, /Cross-origin request rejected/);
});

test('simulated wallet endpoints fail closed', () => {
  for (const route of ['/api/vault/create', '/api/vault/unlock', '/api/wallet/faucet', '/api/wallet/send', '/api/wallet/history']) {
    assert.ok(server.includes(route), route);
  }
  assert.match(server, /wallet operations are disabled/);
});

test('POST request bodies are bounded', () => {
  assert.match(server, /totalBytes > 1024 \* 1024/);
});
