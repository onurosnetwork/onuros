'use strict';

// Read-only local UI bridge. Wallet creation, unlocking, note discovery,
// faucet claims, and transfers are disabled until real cryptography and
// consensus-backed state transitions are available.

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const PORT = Number(process.env.PORT || 3344);
const HOST = '127.0.0.1';
const HTML_PATH = path.join(__dirname, 'public', 'index.html');

if (!Number.isInteger(PORT) || PORT < 1024 || PORT > 65535) {
  throw new Error('PORT must be an integer between 1024 and 65535');
}
if (!fs.existsSync(HTML_PATH)) {
  throw new Error('Wallet UI asset is missing: public/index.html');
}

function sendJson(res, status, payload) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer'
  });
  res.end(JSON.stringify(payload));
}

const server = http.createServer((req, res) => {
  const allowedHosts = new Set([`127.0.0.1:${PORT}`, `localhost:${PORT}`]);
  if (!allowedHosts.has(req.headers.host)) {
    sendJson(res, 403, { error: 'Host not allowed' });
    return;
  }

  const origin = req.headers.origin;
  if (origin && origin !== `http://127.0.0.1:${PORT}` && origin !== `http://localhost:${PORT}`) {
    sendJson(res, 403, { error: 'Origin not allowed' });
    return;
  }

  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Allow': 'GET, HEAD, OPTIONS',
      'Cache-Control': 'no-store'
    });
    res.end();
    return;
  }

  let url;
  try {
    url = new URL(req.url, `http://127.0.0.1:${PORT}`);
  } catch {
    sendJson(res, 400, { error: 'Invalid request URL' });
    return;
  }

  if ((req.method === 'GET' || req.method === 'HEAD') &&
      (url.pathname === '/' || url.pathname === '/index.html')) {
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Length': fs.statSync(HTML_PATH).size,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; connect-src 'self' http://127.0.0.1:* http://localhost:*; img-src 'self' data: blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    });
    if (req.method === 'HEAD') {
      res.end();
    } else {
      fs.createReadStream(HTML_PATH).pipe(res);
    }
    return;
  }

  if (url.pathname.startsWith('/api/')) {
    if (url.pathname === '/api/status' && req.method === 'GET') {
      sendJson(res, 200, {
        hasVault: false,
        isUnlocked: false,
        address: null,
        balance: null,
        wallet_status: 'unavailable_not_implemented',
        node_status: 'not_checked'
      });
      return;
    }

    sendJson(res, 503, {
      error: 'Wallet operations are disabled. This prototype does not implement genuine MAYO key management, encrypted vault storage, authenticated note scanning, or consensus-verified transactions.'
    });
    return;
  }

  sendJson(res, 404, { error: 'Not found' });
});

server.requestTimeout = 5000;
server.headersTimeout = 6000;
server.keepAliveTimeout = 5000;
server.maxHeadersCount = 50;

server.listen(PORT, HOST, () => {
  console.log('Onuros desktop wallet prototype started in read-only mode.');
  console.log(`Local UI: http://${HOST}:${PORT}`);
  console.log('Wallet operations are disabled; no keys, notes, or balances are fabricated.');
});

server.on('error', (error) => {
  console.error('Local UI server failed:', error.message);
  process.exitCode = 1;
});
