const fs = require('fs');
let html = fs.readFileSync('C:/Users/amaal/wormhole-chain/wormhole-gui/public/index.html', 'utf8');

// Replace the modal overlay content
const startModal = html.indexOf('<!-- DUAL-MODE AUTH OVERLAY');
const endModal = html.indexOf('<!-- Main Left Sidebar -->');

const newModalSection = `<!-- ALL-IN-ONE AUTH OVERLAY: CREATE (WITH 24 WORDS) VS UNLOCK VS RESTORE -->
  <div class="auth-overlay" id="auth-modal">
    <div class="auth-card" style="max-width: 520px; max-height: 92vh; overflow-y: auto;">
      <div class="auth-header">
        <div class="auth-icon">
          <svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/></svg>
        </div>
        <h2 style="font-size: 1.3rem; font-weight: 800;">Onuros Wormhole Wallet</h2>
        <div class="badge-offline">
          <svg width="10" height="10" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15l-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8l-9 9z"/></svg>
          OFFLINE-FIRST &bull; POST-QUANTUM SHIELDED
        </div>
      </div>

      <!-- Mode Selector Tabs -->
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

      <!-- Form Mode 1: Create New Wallet (Instant 24 Words + Password) -->
      <div id="form-create" style="display: flex; flex-direction: column; gap: 0.85rem;">
        <div>
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.35rem;">
            <label style="font-size: 0.78rem; font-weight: 700; color: var(--accent-cyan);">Your 24-Word Secret Recovery Phrase</label>
            <button onclick="refreshNewMnemonic()" class="btn btn-secondary" style="font-size: 0.7rem; padding: 0.2rem 0.6rem; border-radius: 6px;">↻ New Words</button>
          </div>
          <p style="color: var(--text-muted); font-size: 0.74rem; line-height: 1.3; margin-bottom: 0.45rem;">
            Write down these 24 words in exact order. Store them safely offline!
          </p>

          <!-- 24-Word Grid -->
          <div id="seed-grid" style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.35rem; background: #0B0F19; border: 1px solid var(--card-border); border-radius: 10px; padding: 0.75rem; max-height: 190px; overflow-y: auto;">
            <!-- Populated automatically on load -->
          </div>

          <button class="btn btn-secondary" onclick="copySeedPhrase()" style="width: 100%; margin-top: 0.5rem; font-size: 0.78rem; padding: 0.45rem;">
            📋 Copy 24 Words to Clipboard
          </button>
        </div>

        <div style="border-top: 1px solid var(--card-border); padding-top: 0.75rem; display: flex; flex-direction: column; gap: 0.75rem;">
          <div>
            <label style="font-size: 0.78rem; color: var(--text-muted); display: block; margin-bottom: 0.3rem;">Choose Master Password (to unlock on this PC)</label>
            <div class="input-wrapper">
              <input type="password" id="create-pass" class="input-box" placeholder="Enter password (min 4 characters)" oninput="checkStrength(this.value)">
              <button class="toggle-pass" onclick="togglePass('create-pass')">👁️</button>
            </div>
            <div class="strength-meter">
              <div class="strength-fill" id="meter-fill"></div>
            </div>
          </div>

          <div>
            <label style="font-size: 0.78rem; color: var(--text-muted); display: block; margin-bottom: 0.3rem;">Confirm Master Password</label>
            <div class="input-wrapper">
              <input type="password" id="create-pass-confirm" class="input-box" placeholder="Confirm your password">
              <button class="toggle-pass" onclick="togglePass('create-pass-confirm')">👁️</button>
            </div>
          </div>
        </div>

        <button class="btn" onclick="handleCreateWalletWithMnemonic()">
          Create &amp; Secure My Shielded Wallet ✓
        </button>

        <div id="create-error-msg" style="color: var(--accent-red); font-size: 0.8rem; text-align: center; display: none;"></div>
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

html = html.substring(0, startModal) + newModalSection + html.substring(endModal);
fs.writeFileSync('C:/Users/amaal/wormhole-chain/wormhole-gui/public/index.html', html, 'utf8');
console.log('Successfully replaced modal section with instant 24-word grid');
