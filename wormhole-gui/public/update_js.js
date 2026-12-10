const fs = require('fs');
let html = fs.readFileSync('C:/Users/amaal/wormhole-chain/wormhole-gui/public/index.html', 'utf8');

const jsCodeToInject = `
    let tempEntropy = null;
    let tempMnemonic = [];
    let tempPassword = '';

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

    function setAuthMode(mode) {
      document.getElementById('auth-error-msg').style.display = 'none';
      document.getElementById('tab-btn-create').className = mode === 'create' ? 'mode-tab active' : 'mode-tab';
      document.getElementById('tab-btn-unlock').className = mode === 'unlock' ? 'mode-tab active' : 'mode-tab';
      document.getElementById('tab-btn-restore').className = mode === 'restore' ? 'mode-tab active' : 'mode-tab';

      document.getElementById('form-create').style.display = mode === 'create' ? 'flex' : 'none';
      document.getElementById('form-seed-backup').style.display = 'none';
      document.getElementById('form-unlock').style.display = mode === 'unlock' ? 'flex' : 'none';
      document.getElementById('form-restore').style.display = mode === 'restore' ? 'flex' : 'none';
    }

    async function proceedToSeedBackup() {
      const pass = document.getElementById('create-pass').value;
      const confirm = document.getElementById('create-pass-confirm').value;
      const errEl = document.getElementById('auth-error-msg');
      errEl.style.display = 'none';

      if (!pass || pass.length < 4) {
        errEl.textContent = 'Password must be at least 4 characters';
        errEl.style.display = 'block';
        return;
      }
      if (pass !== confirm) {
        errEl.textContent = 'Passwords do not match';
        errEl.style.display = 'block';
        return;
      }

      tempPassword = pass;
      tempEntropy = window.crypto.getRandomValues(new Uint8Array(32));
      tempMnemonic = await entropyToMnemonic(tempEntropy);

      // Render 24 Words Grid
      const grid = document.getElementById('seed-grid');
      grid.innerHTML = tempMnemonic.map((w, i) => \`
        <div style="background: rgba(255,255,255,0.04); border: 1px solid var(--card-border); border-radius: 8px; padding: 0.35rem 0.5rem; display: flex; align-items: center; gap: 0.35rem; font-family: var(--mono); font-size: 0.76rem;">
          <span style="color: var(--text-dim); font-size: 0.65rem;">\${(i + 1).toString().padStart(2, '0')}</span>
          <span style="color: #fff; font-weight: 700;">\${w}</span>
        </div>
      \`).join('');

      document.getElementById('form-create').style.display = 'none';
      document.getElementById('form-seed-backup').style.display = 'flex';
    }

    function copySeedPhrase() {
      if (tempMnemonic.length > 0) {
        navigator.clipboard.writeText(tempMnemonic.join(' '));
        alert('✓ Copied 24 Secret Words to clipboard! Store them in a safe place.');
      }
    }

    async function finishWalletCreation() {
      if (!tempEntropy || !tempPassword) return;
      try {
        currentVault = await createLocalVaultFromEntropy(tempPassword, tempEntropy, tempMnemonic);
        isVaultUnlocked = true;
        document.getElementById('auth-modal').style.display = 'none';
        renderDashboard();
      } catch (e) {
        const errEl = document.getElementById('auth-error-msg');
        errEl.textContent = e.message || 'Creation failed';
        errEl.style.display = 'block';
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
        return;
      }
      if (!pass || pass.length < 4) {
        errEl.textContent = 'Password must be at least 4 characters';
        errEl.style.display = 'block';
        return;
      }
      if (pass !== confirm) {
        errEl.textContent = 'Passwords do not match';
        errEl.style.display = 'block';
        return;
      }

      try {
        const entropy = await mnemonicToEntropy(phrase);
        const words = phrase.toLowerCase().split(/\\s+/);
        currentVault = await createLocalVaultFromEntropy(pass, entropy, words);
        isVaultUnlocked = true;
        document.getElementById('auth-modal').style.display = 'none';
        renderDashboard();
      } catch (e) {
        errEl.textContent = e.message || 'Invalid recovery phrase';
        errEl.style.display = 'block';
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

// Replace unlockLocalVault to handle version 4 payload
const oldUnlock = html.substring(
  html.indexOf('async function unlockLocalVault(password) {'),
  html.indexOf('// CHECK VAULT STATUS SYNCHRONOUSLY FIRST')
);

const newUnlock = `async function unlockLocalVault(password) {
      const raw = localStorage.getItem(VAULT_STORAGE_KEY);
      if (!raw) throw new Error('No vault found on this device');
      const vault = JSON.parse(raw);

      const salt = new Uint8Array(vault.salt.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));
      const iv = new Uint8Array(vault.iv.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));
      const cipherHex = vault.encryptedPayload || vault.encryptedSeed;
      const data = new Uint8Array(cipherHex.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));

      const key = await deriveArgonKey(password, salt);
      try {
        const decrypted = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, data);
        const decoded = new TextDecoder().decode(decrypted);
        let payload = null;
        try { payload = JSON.parse(decoded); } catch (e) { payload = { seedHex: decoded }; }
        return { vault, payload };
      } catch (e) {
        throw new Error('Invalid master password');
      }
    }
`;

// Insert the BIP-39 logic and updated unlock function
html = html.replace('// MODE SWITCHER: \'create\' vs \'unlock\'', jsCodeToInject);
html = html.replace(oldUnlock, newUnlock);

fs.writeFileSync('C:/Users/amaal/wormhole-chain/wormhole-gui/public/index.html', html, 'utf8');
console.log('Successfully updated index.html with BIP-39 logic');
