const fs = require('fs');
let html = fs.readFileSync('C:/Users/amaal/wormhole-chain/wormhole-gui/public/index.html', 'utf8');

const oldModalContent = html.substring(
  html.indexOf('<!-- Mode Selector Tabs: Create vs Unlock -->'),
  html.indexOf('<!-- Main Left Sidebar -->')
);

const newModalContent = `<!-- Mode Selector Tabs: Create vs Unlock vs Restore -->
      <div style="display: flex; background: rgba(255, 255, 255, 0.04); border: 1px solid var(--card-border); border-radius: 12px; padding: 0.3rem; gap: 0.3rem;">
        <button id="tab-btn-create" class="mode-tab active" onclick="setAuthMode('create')">
          ➕ Create New
        </button>
        <button id="tab-btn-unlock" class="mode-tab" onclick="setAuthMode('unlock')">
          🔓 Unlock
        </button>
        <button id="tab-btn-restore" class="mode-tab" onclick="setAuthMode('restore')">
          🔄 Restore 24 Words
        </button>
      </div>

      <!-- Form Mode 1: Create New Wallet (Step 1: Password) -->
      <div id="form-create" style="display: flex; flex-direction: column; gap: 1rem;">
        <p style="color: var(--text-muted); font-size: 0.82rem; line-height: 1.4;">
          Step 1 of 2: Set a master password to protect your wallet vault on this device.
        </p>

        <div>
          <label style="font-size: 0.78rem; color: var(--text-muted); display: block; margin-bottom: 0.35rem;">Choose Master Password</label>
          <div class="input-wrapper">
            <input type="password" id="create-pass" class="input-box" placeholder="Choose a password (min 4 characters)" oninput="checkStrength(this.value)">
            <button class="toggle-pass" onclick="togglePass('create-pass')">👁️</button>
          </div>
          <div class="strength-meter">
            <div class="strength-fill" id="meter-fill"></div>
          </div>
        </div>

        <div>
          <label style="font-size: 0.78rem; color: var(--text-muted); display: block; margin-bottom: 0.35rem;">Confirm Master Password</label>
          <div class="input-wrapper">
            <input type="password" id="create-pass-confirm" class="input-box" placeholder="Confirm your password">
            <button class="toggle-pass" onclick="togglePass('create-pass-confirm')">👁️</button>
          </div>
        </div>

        <button class="btn" onclick="proceedToSeedBackup()">
          Generate 24-Word Recovery Phrase →
        </button>
      </div>

      <!-- Step 2: 24-Word Secret Recovery Phrase Backup (MetaMask Style) -->
      <div id="form-seed-backup" style="display: none; flex-direction: column; gap: 1rem;">
        <div>
          <h3 style="font-size: 1.1rem; font-weight: 800; color: var(--accent-cyan);">Secret Recovery Phrase (24 Words)</h3>
          <p style="color: var(--text-muted); font-size: 0.78rem; line-height: 1.4; margin-top: 0.25rem;">
            Write down or copy these 24 words in the exact order shown. Never share them with anyone!
          </p>
        </div>

        <div id="seed-grid" style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.45rem; background: #0B0F19; border: 1px solid var(--card-border); border-radius: 12px; padding: 0.85rem; max-height: 240px; overflow-y: auto;">
          <!-- Populated dynamically -->
        </div>

        <div style="background: rgba(245, 158, 11, 0.08); border: 1px solid rgba(245, 158, 11, 0.25); border-radius: 8px; padding: 0.65rem; font-size: 0.72rem; color: #FDE68A;">
          🔒 <strong>Do not lose these words:</strong> Anyone with these 24 words can access all your funds. Wormhole cannot restore them if lost.
        </div>

        <div style="display: flex; gap: 0.5rem;">
          <button class="btn btn-secondary" onclick="copySeedPhrase()" style="flex: 1; font-size: 0.78rem; padding: 0.7rem;">
            📋 Copy 24 Words
          </button>
          <button class="btn" onclick="finishWalletCreation()" style="flex: 1.4; font-size: 0.8rem; padding: 0.7rem;">
            I Have Saved My 24 Words ✓
          </button>
        </div>
      </div>

      <!-- Form Mode 2: Unlock Existing Wallet -->
      <div id="form-unlock" style="display: none; flex-direction: column; gap: 1rem;">
        <p style="color: var(--text-muted); font-size: 0.82rem; line-height: 1.4;">
          Enter the master password you chose when creating your wallet on this computer.
        </p>

        <div>
          <label style="font-size: 0.78rem; color: var(--text-muted); display: block; margin-bottom: 0.35rem;">Master Vault Password</label>
          <div class="input-wrapper">
            <input type="password" id="unlock-pass" class="input-box" placeholder="Enter your password">
            <button class="toggle-pass" onclick="togglePass('unlock-pass')">👁️</button>
          </div>
        </div>

        <button class="btn" onclick="handleUnlockWallet()">
          Unlock My Wallet
        </button>

        <div style="text-align: center; margin-top: 0.25rem;">
          <button onclick="confirmResetVault()" style="background: none; border: none; color: var(--text-dim); font-size: 0.75rem; text-decoration: underline; cursor: pointer;">
            Reset Local Vault (Clear old keys &amp; start fresh)
          </button>
        </div>
      </div>

      <!-- Form Mode 3: Restore with 24 or 12 Words -->
      <div id="form-restore" style="display: none; flex-direction: column; gap: 0.85rem;">
        <p style="color: var(--text-muted); font-size: 0.82rem; line-height: 1.4;">
          Restore your wallet and all post-quantum MAYO-3 keys from your Secret Recovery Phrase.
        </p>

        <div>
          <label style="font-size: 0.78rem; color: var(--text-muted); display: block; margin-bottom: 0.35rem;">Secret Recovery Phrase (12 or 24 words)</label>
          <textarea id="restore-phrase-input" class="input-box" rows="3" placeholder="paste your words separated by spaces..."></textarea>
        </div>

        <div>
          <label style="font-size: 0.78rem; color: var(--text-muted); display: block; margin-bottom: 0.35rem;">Choose New Password for this Device</label>
          <div class="input-wrapper">
            <input type="password" id="restore-pass" class="input-box" placeholder="Enter new password">
            <button class="toggle-pass" onclick="togglePass('restore-pass')">👁️</button>
          </div>
        </div>

        <div>
          <label style="font-size: 0.78rem; color: var(--text-muted); display: block; margin-bottom: 0.35rem;">Confirm New Password</label>
          <div class="input-wrapper">
            <input type="password" id="restore-pass-confirm" class="input-box" placeholder="Confirm new password">
            <button class="toggle-pass" onclick="togglePass('restore-pass-confirm')">👁️</button>
          </div>
        </div>

        <button class="btn" onclick="handleRestoreWallet()">
          Restore Wallet from Seed
        </button>
      </div>

      <div id="auth-error-msg" style="color: var(--accent-red); font-size: 0.82rem; text-align: center; display: none;"></div>
    </div>
  </div>

  `;

html = html.replace(oldModalContent, newModalContent);
fs.writeFileSync('C:/Users/amaal/wormhole-chain/wormhole-gui/public/index.html', html, 'utf8');
console.log('Successfully updated index.html with 3-tab 24-word modal');
