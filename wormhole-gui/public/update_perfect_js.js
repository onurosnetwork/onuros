const fs = require('fs');
let html = fs.readFileSync('C:/Users/amaal/wormhole-chain/wormhole-gui/public/index.html', 'utf8');

const jsBlock = `
    let currentMnemonic = [];
    let currentEntropy = null;

    // BIP-39 Standard Functions
    async function entropyToMnemonic(entropy) {
      const hashBuf = await window.crypto.subtle.digest('SHA-256', entropy);
      const hash = new Uint8Array(hashBuf);
      let bits = '';
      for (let b of entropy) bits += b.toString(2).padStart(8, '0');
      for (let b of hash) bits += b.toString(2).padStart(8, '0');
      const totalBits = entropy.length * 8 + (entropy.length * 8 / 32);
      const words = [];
      for (let i = 0; i < totalBits; i += 11) {
        const idx = parseInt(bits.slice(i, i + 11), 2);
        words.push(BIP39_WORDS[idx]);
      }
      return words;
    }

    async function mnemonicToEntropy(phrase) {
      const list = phrase.trim().toLowerCase().split(/\\s+/);
      if (list.length !== 24 && list.length !== 12) {
        throw new Error('Recovery phrase must be exactly 12 or 24 words (got ' + list.length + ')');
      }
      let bits = '';
      for (let w of list) {
        const idx = BIP39_WORDS.indexOf(w);
        if (idx === -1) throw new Error('Invalid BIP-39 word: "' + w + '"');
        bits += idx.toString(2).padStart(11, '0');
      }
      const entropyBitsLen = list.length === 24 ? 256 : 128;
      const checksumBitsLen = entropyBitsLen / 32;
      const entropyBits = bits.slice(0, entropyBitsLen);
      const checksumBits = bits.slice(entropyBitsLen, entropyBitsLen + checksumBitsLen);

      const bytes = new Uint8Array(entropyBitsLen / 8);
      for (let i = 0; i < entropyBitsLen; i += 8) {
        bytes[i / 8] = parseInt(entropyBits.slice(i, i + 8), 2);
      }

      const hashBuf = await window.crypto.subtle.digest('SHA-256', bytes);
      const hash = new Uint8Array(hashBuf);
      const hashBits = hash[0].toString(2).padStart(8, '0').slice(0, checksumBitsLen);
      if (hashBits !== checksumBits) {
        throw new Error('Invalid recovery phrase checksum. Please verify words and order.');
      }
      return bytes;
    }

    async function refreshNewMnemonic() {
      currentEntropy = window.crypto.getRandomValues(new Uint8Array(32));
      currentMnemonic = await entropyToMnemonic(currentEntropy);
      const grid = document.getElementById('seed-grid');
      if (grid) {
        grid.innerHTML = currentMnemonic.map((w, i) => \`
          <div style="background: rgba(255,255,255,0.04); border: 1px solid var(--card-border); border-radius: 8px; padding: 0.35rem 0.5rem; display: flex; align-items: center; gap: 0.35rem; font-family: var(--mono); font-size: 0.76rem;">
            <span style="color: var(--text-dim); font-size: 0.65rem;">\${(i + 1).toString().padStart(2, '0')}</span>
            <span style="color: #fff; font-weight: 700;">\${w}</span>
          </div>
        \`).join('');
      }
    }

    function copySeedPhrase() {
      if (currentMnemonic.length > 0) {
        navigator.clipboard.writeText(currentMnemonic.join(' '));
        alert('✓ Copied 24 Secret Words to clipboard!\\n\\nStore them in a safe place.');
      }
    }

    function setAuthMode(mode) {
      const cErr = document.getElementById('create-error-msg');
      if (cErr) cErr.style.display = 'none';
      const aErr = document.getElementById('auth-error-msg');
      if (aErr) aErr.style.display = 'none';

      document.getElementById('tab-btn-create').className = mode === 'create' ? 'mode-tab active' : 'mode-tab';
      document.getElementById('tab-btn-unlock').className = mode === 'unlock' ? 'mode-tab active' : 'mode-tab';
      document.getElementById('tab-btn-restore').className = mode === 'restore' ? 'mode-tab active' : 'mode-tab';

      document.getElementById('form-create').style.display = mode === 'create' ? 'flex' : 'none';
      document.getElementById('form-unlock').style.display = mode === 'unlock' ? 'flex' : 'none';
      document.getElementById('form-restore').style.display = mode === 'restore' ? 'flex' : 'none';

      if (mode === 'create' && (!currentMnemonic || currentMnemonic.length === 0)) {
        refreshNewMnemonic();
      }
    }

    async function handleCreateWalletWithMnemonic() {
      const pass = document.getElementById('create-pass').value;
      const confirm = document.getElementById('create-pass-confirm').value;
      const errEl = document.getElementById('create-error-msg');
      errEl.style.display = 'none';

      if (!pass || pass.length < 4) {
        errEl.textContent = 'Please enter a master password with at least 4 characters';
        errEl.style.display = 'block';
        alert('Please enter a master password with at least 4 characters');
        return;
      }
      if (pass !== confirm) {
        errEl.textContent = 'Passwords do not match';
        errEl.style.display = 'block';
        alert('Passwords do not match. Please re-enter.');
        return;
      }

      try {
        if (!currentEntropy || currentMnemonic.length === 0) {
          await refreshNewMnemonic();
        }
        currentVault = await createLocalVaultFromEntropy(pass, currentEntropy, currentMnemonic);
        isVaultUnlocked = true;
        document.getElementById('auth-modal').style.display = 'none';
        renderDashboard();
        alert('✓ Shielded Wallet Created Successfully!\\nYour 24-word recovery phrase is active.');
      } catch (e) {
        errEl.textContent = e.message || 'Creation failed';
        errEl.style.display = 'block';
        alert('Error: ' + e.message);
      }
    }

    async function handleRestoreWallet() {
      const phrase = document.getElementById('restore-phrase-input').value.trim();
      const pass = document.getElementById('restore-pass').value;
      const confirm = document.getElementById('restore-pass-confirm').value;
      const errEl = document.getElementById('auth-error-msg');
      errEl.style.display = 'none';

      if (!phrase) {
        errEl.textContent = 'Please enter your recovery phrase';
        errEl.style.display = 'block';
        alert('Please enter your recovery phrase');
        return;
      }
      if (!pass || pass.length < 4) {
        errEl.textContent = 'Password must be at least 4 characters';
        errEl.style.display = 'block';
        alert('Password must be at least 4 characters');
        return;
      }
      if (pass !== confirm) {
        errEl.textContent = 'Passwords do not match';
        errEl.style.display = 'block';
        alert('Passwords do not match');
        return;
      }

      try {
        const entropy = await mnemonicToEntropy(phrase);
        const words = phrase.toLowerCase().split(/\\s+/);
        currentVault = await createLocalVaultFromEntropy(pass, entropy, words);
        isVaultUnlocked = true;
        document.getElementById('auth-modal').style.display = 'none';
        renderDashboard();
        alert('✓ Wallet Restored Successfully from Recovery Phrase!');
      } catch (e) {
        errEl.textContent = e.message || 'Invalid recovery phrase';
        errEl.style.display = 'block';
        alert('Error: ' + e.message);
      }
    }

    async function createLocalVaultFromEntropy(password, entropyBytes, mnemonicWords) {
      const salt = window.crypto.getRandomValues(new Uint8Array(16));
      const iv = window.crypto.getRandomValues(new Uint8Array(12));
      const key = await deriveArgonKey(password, salt);

      const seedHex = Array.from(entropyBytes).map(b => b.toString(16).padStart(2, '0')).join('');

      const enc = new TextEncoder();
      const hashBuf = await window.crypto.subtle.digest('SHA-256', enc.encode('ONRS_MAYO3_ADDR_V1' + seedHex));
      const address = 'ONRS_' + Array.from(new Uint8Array(hashBuf)).map(b => b.toString(16).padStart(2, '0')).join('');

      const ivkBuf = await window.crypto.subtle.digest('SHA-256', enc.encode('ONRS_IVK_V1' + seedHex));
      const ivk = 'IVK_' + Array.from(new Uint8Array(ivkBuf)).map(b => b.toString(16).padStart(2, '0')).join('');

      const ovkBuf = await window.crypto.subtle.digest('SHA-256', enc.encode('ONRS_OVK_V1' + seedHex));
      const ovk = 'OVK_' + Array.from(new Uint8Array(ovkBuf)).map(b => b.toString(16).padStart(2, '0')).join('');

      const payload = JSON.stringify({
        seedHex,
        mnemonic: mnemonicWords ? mnemonicWords.join(' ') : ''
      });

      const cipher = await window.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv }, key, enc.encode(payload)
      );

      const vault = {
        version: 4,
        salt: Array.from(salt).map(b => b.toString(16).padStart(2, '0')).join(''),
        iv: Array.from(iv).map(b => b.toString(16).padStart(2, '0')).join(''),
        address: address,
        ivk: ivk,
        ovk: ovk,
        encryptedPayload: Array.from(new Uint8Array(cipher)).map(b => b.toString(16).padStart(2, '0')).join(''),
        balance: 0,
        notes: [],
        history: [],
        created_at: new Date().toISOString()
      };

      localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(vault));
      return vault;
    }
`;

// Replace from let tempEntropy to createLocalVaultFromEntropy
const startIdx = html.indexOf('let tempEntropy = null;');
const endIdx = html.indexOf('async function unlockLocalVault(password) {');

html = html.substring(0, startIdx) + jsBlock.trim() + '\n\n    ' + html.substring(endIdx);

// Also make sure initVaultLifecycle calls refreshNewMnemonic
html = html.replace("setAuthMode('create');", "setAuthMode('create'); refreshNewMnemonic();");

fs.writeFileSync('C:/Users/amaal/wormhole-chain/wormhole-gui/public/index.html', html, 'utf8');
console.log('Successfully injected instant 24-word JS handlers');
