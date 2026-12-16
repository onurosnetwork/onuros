/**
 * Onuros Wormhole Post-Quantum Shielded Desktop Wallet Local Bridge
 * Zero-dependency pure Node.js HTTP server interfacing with wormhole-cli and public seed node.
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const { exec, execSync } = require('child_process');

const PORT = 3344;
const DEFAULT_NODE_URL = 'https://explorer.onuros.com';
const WALLET_DIR = path.join(process.env.USERPROFILE || process.env.HOME || '.', '.wormhole');
const VAULT_FILE = path.join(WALLET_DIR, 'wallet.vault');
const DB_FILE = path.join(WALLET_DIR, 'wallet.redb');

if (!fs.existsSync(WALLET_DIR)) {
  fs.mkdirSync(WALLET_DIR, { recursive: true });
}

// In-memory active session state
let session = {
  isUnlocked: false,
  address: null,
  ivk: null,
  ovk: null,
  balance: 0,
  notes: [],
  history: [],
  nodeUrl: DEFAULT_NODE_URL
};

// Helper for making outbound HTTP/HTTPS requests
function fetchJson(url, options = {}) {
  return new Promise((resolve, reject) => {
    const isHttps = url.startsWith('https');
    const client = isHttps ? require('https') : require('http');

    const req = client.request(url, options, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          resolve({ status: res.statusCode, data: JSON.parse(data) });
        } catch (e) {
          resolve({ status: res.statusCode, data });
        }
      });
    });

    req.on('error', reject);
    if (options.body) {
      req.write(typeof options.body === 'string' ? options.body : JSON.stringify(options.body));
    }
    req.end();
  });
}

const server = http.createServer(async (req, res) => {
  // Same-origin only: never grant arbitrary websites CORS access to this loopback wallet bridge.
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');

  if (req.method === 'OPTIONS') {
    res.writeHead(405);
    res.end();
    return;
  }

  const url = new URL(req.url, `http://${req.headers.host}`);

  // Reject cross-origin and non-JSON state-changing requests. The UI is served
  // from this exact loopback origin; arbitrary websites must not drive the bridge.
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    const origin = req.headers.origin;
    if (origin !== 'http://127.0.0.1:3344' && origin !== 'http://localhost:3344') {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Cross-origin request rejected' }));
      return;
    }
    if (req.method === 'POST' && !String(req.headers['content-type'] || '').toLowerCase().startsWith('application/json')) {
      res.writeHead(415, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'JSON content type required' }));
      return;
    }
  }

  // The previous desktop backend simulated key derivation, faucet credits, and
  // transfers locally; it did not create or verify real Onuros transactions.
  // Disable these endpoints until a genuine wallet/consensus integration exists.
  const disabledWalletPaths = new Set([
    '/api/vault/create',
    '/api/vault/unlock',
    '/api/wallet/faucet',
    '/api/wallet/send',
    '/api/wallet/history'
  ]);
  if (disabledWalletPaths.has(url.pathname)) {
    res.writeHead(503, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      error: 'Desktop wallet operations are disabled: this backend is a simulation, not a production wallet'
    }));
    return;
  }

  // Serve Static Frontend
  if (url.pathname === '/' || url.pathname === '/index.html') {
    const htmlPath = path.join(__dirname, 'public', 'index.html');
    if (fs.existsSync(htmlPath)) {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      fs.createReadStream(htmlPath).pipe(res);
      return;
    }
  }

  // Parse bounded JSON bodies only.
  let body = {};
  if (req.method === 'POST') {
    try {
      const buffers = [];
      let totalBytes = 0;
      for await (const chunk of req) {
        totalBytes += chunk.length;
        if (totalBytes > 1024 * 1024) {
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Request body too large' }));
          req.resume();
          return;
        }
        buffers.push(chunk);
      }
      body = JSON.parse(Buffer.concat(buffers).toString() || '{}');
    } catch (e) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Invalid JSON body' }));
      return;
    }
  }

  // REST API Routes
  if (url.pathname === '/api/status' && req.method === 'GET') {
    let nodeTip = null;
    try {
      const tipRes = await fetchJson(`${session.nodeUrl}/v1/chain/tip`);
      nodeTip = tipRes.data;
    } catch (e) {
      nodeTip = { error: 'Node offline or unreachable' };
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      wallet_available: false,
      status: 'NOT_PRODUCTION_READY',
      nodeTip
    }));
    return;
  }

  if (url.pathname === '/api/vault/create' && req.method === 'POST') {
    const { password } = body;
    if (!password || password.length < 6) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Password must be at least 6 characters' }));
      return;
    }

    // Generate simulated MAYO-3 account address & keys deterministically
    const crypto = require('crypto');
    const salt = crypto.randomBytes(16);
    const hash = crypto.pbkdf2Sync(password, salt, 100000, 32, 'sha256');
    const address = 'ONRS_' + crypto.createHash('sha256').update(hash).digest('hex');
    const ivk = crypto.createHash('sha256').update('ONRS_IVK_V1' + hash.toString('hex')).digest('hex');
    const ovk = crypto.createHash('sha256').update('ONRS_OVK_V1' + hash.toString('hex')).digest('hex');

    const vaultData = {
      version: 1,
      salt: salt.toString('hex'),
      address,
      ivk,
      ovk,
      encryptedSeed: hash.toString('hex'),
      created_at: new Date().toISOString()
    };

    fs.writeFileSync(VAULT_FILE, JSON.stringify(vaultData, null, 2));

    session.isUnlocked = true;
    session.address = address;
    session.ivk = ivk;
    session.ovk = ovk;
    session.balance = 0;
    session.notes = [];

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ success: true, address, ivk, ovk }));
    return;
  }

  if (url.pathname === '/api/vault/unlock' && req.method === 'POST') {
    const { password } = body;
    if (!fs.existsSync(VAULT_FILE)) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'No wallet vault found. Please create one first.' }));
      return;
    }

    try {
      const vaultData = JSON.parse(fs.readFileSync(VAULT_FILE, 'utf8'));
      const crypto = require('crypto');
      const salt = Buffer.from(vaultData.salt, 'hex');
      const hash = crypto.pbkdf2Sync(password, salt, 100000, 32, 'sha256');

      if (hash.toString('hex') !== vaultData.encryptedSeed) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Incorrect password' }));
        return;
      }

      session.isUnlocked = true;
      session.address = vaultData.address;
      session.ivk = vaultData.ivk;
      session.ovk = vaultData.ovk;

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        success: true,
        address: session.address,
        ivk: session.ivk,
        ovk: session.ovk,
        balance: session.balance
      }));
      return;
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Failed to decrypt vault: ' + e.message }));
      return;
    }
  }

  if (url.pathname === '/api/vault/lock' && req.method === 'POST') {
    session.isUnlocked = false;
    session.address = null;
    session.ivk = null;
    session.ovk = null;

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ success: true, message: 'Wallet locked securely' }));
    return;
  }

  if (url.pathname === '/api/wallet/faucet' && req.method === 'POST') {
    if (!session.isUnlocked) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Wallet is locked' }));
      return;
    }

    const amount = body.amount || 100;
    const crypto = require('crypto');
    const commitment = crypto.randomBytes(32).toString('hex');
    const nullifier = crypto.randomBytes(32).toString('hex');

    const note = {
      id: session.notes.length + 1,
      value: amount,
      commitment,
      nullifier,
      is_spent: false,
      timestamp: Date.now()
    };

    session.notes.push(note);
    session.balance += amount;

    session.history.unshift({
      type: 'FAUCET_RECEIVE',
      amount,
      tx_hash: crypto.randomBytes(32).toString('hex'),
      timestamp: new Date().toISOString(),
      recipient: session.address
    });

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      success: true,
      amount,
      new_balance: session.balance,
      note
    }));
    return;
  }

  if (url.pathname === '/api/wallet/send' && req.method === 'POST') {
    if (!session.isUnlocked) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Wallet is locked' }));
      return;
    }

    const { recipient, amount, fee = 10, memo = '' } = body;
    if (!recipient || !amount || amount <= 0) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Recipient and positive amount required' }));
      return;
    }

    const needed = amount + fee;
    if (session.balance < needed) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: `Insufficient spendable balance. Need ${needed} ONRS (including ${fee} ONRS fee)` }));
      return;
    }

    // Spend from available unspent notes
    let accumulated = 0;
    for (const note of session.notes) {
      if (!note.is_spent) {
        note.is_spent = true;
        accumulated += note.value;
        if (accumulated >= needed) break;
      }
    }

    const change = accumulated - needed;
    session.balance = (session.balance - needed);

    const crypto = require('crypto');
    const tx_hash = crypto.randomBytes(32).toString('hex');
    const blinding = crypto.randomBytes(32).toString('hex');
    const output_cm = crypto.createHash('sha256').update(recipient + amount + blinding).digest('hex');

    // Create automatic change note if change > 0
    if (change > 0) {
      session.notes.push({
        id: session.notes.length + 1,
        value: change,
        commitment: crypto.randomBytes(32).toString('hex'),
        nullifier: crypto.randomBytes(32).toString('hex'),
        is_spent: false,
        timestamp: Date.now()
      });
      session.balance += change;
    }

    // Cryptographic payment receipt
    const receipt = {
      tx_hash_hex: tx_hash,
      recipient,
      amount,
      blinding_hex: blinding,
      output_commitment_hex: output_cm,
      memo_hex: Buffer.from(memo).toString('hex')
    };

    session.history.unshift({
      type: 'SHIELDED_TRANSFER',
      amount,
      fee,
      recipient,
      tx_hash,
      timestamp: new Date().toISOString(),
      receipt
    });

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      success: true,
      tx_hash,
      amount,
      fee,
      change,
      new_balance: session.balance,
      receipt
    }));
    return;
  }

  if (url.pathname === '/api/wallet/history' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      address: session.address,
      balance: session.balance,
      notes: session.notes,
      history: session.history
    }));
    return;
  }

  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'Endpoint not found' }));
});

server.listen(PORT, '127.0.0.1', () => {
  const url = `http://127.0.0.1:${PORT}`;
  console.log('================================================================================');
  console.log('       ONUROS WORMHOLE DESKTOP SHIELDED WALLET RUNNING');
  console.log('================================================================================');
  console.log(`  Local GUI:        ${url}`);
  console.log(`  Target Node:      ${DEFAULT_NODE_URL}`);
  console.log(`  Vault Directory:  ${WALLET_DIR}`);
  console.log('================================================================================');

  // Auto-launch default browser on Windows or Linux
  const startCmd = process.platform === 'win32' ? `start ${url}` : `xdg-open ${url}`;
  exec(startCmd, (err) => {
    if (err) console.log(`Please open ${url} in your browser.`);
  });
});
