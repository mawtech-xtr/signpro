/* ============================================================
   Signcryption Prototype — app.js
   Web Crypto API Implementation
   Scheme: ECDSA (sign) + ECDH (key agreement) + AES-GCM (encrypt)
   Curve: P-256
   ============================================================ */

'use strict';

// ── State ──────────────────────────────────────────────────────────────────
const state = {
    mawuli: { privEncKey: null, pubEncKey: null, privSigKey: null, pubSigKey: null },
    felix: { privEncKey: null, pubEncKey: null, privSigKey: null, pubSigKey: null },
    signcryptedBundle: null,
    tamperedBundle: null,
};

// ── Utility helpers ─────────────────────────────────────────────────────────
const buf2b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const b642buf = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
const buf2hex = (buf) => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const str2buf = (str) => new TextEncoder().encode(str);
const buf2str = (buf) => new TextDecoder().decode(buf);
const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

async function exportPubKey(key) {
    const raw = await crypto.subtle.exportKey('spki', key);
    return buf2b64(raw);
}
async function exportPrivKey(key) {
    const raw = await crypto.subtle.exportKey('pkcs8', key);
    return buf2b64(raw);
}

function shortKey(b64str) {
    if (!b64str) return '—';
    return b64str.substring(0, 20) + '…' + b64str.slice(-10);
}

function setMonoBox(id, text, state) {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = text;
    el.className = 'mono-box ' + (state || '');
}

function copyToClipboard(text) {
    navigator.clipboard.writeText(text).then(() => showToast('📋 Copied to clipboard!'));
}

function showToast(msg, type = 'info') {
    const t = document.getElementById('toast');
    t.innerHTML = `<span>${type === 'error' ? '❌' : type === 'success' ? '✅' : 'ℹ️'}</span> ${msg}`;
    t.classList.add('show');
    setTimeout(() => t.classList.remove('show'), 2800);
}

function showBanner(id, type, title, msg) {
    const el = document.getElementById(id);
    if (!el) return;
    el.className = `result-banner ${type} show`;
    el.innerHTML = `
    <div class="banner-title"><span class="banner-icon">${type === 'success' ? '✅' : type === 'error' ? '❌' : '⚠️'}</span>${title}</div>
    <div class="banner-msg">${msg}</div>
  `;
}

function hideBanner(id) {
    const el = document.getElementById(id);
    if (el) el.className = 'result-banner';
}

// Step visualizer ─────────────────────────────────────────────────────────
const KEYGEN_STEPS = [
    { title: 'Generate ECDH Key Pair (Mawuli)', desc: 'P-256 curve, for shared key derivation' },
    { title: 'Generate ECDSA Key Pair (Mawuli)', desc: 'P-256 curve, for digital signing' },
    { title: 'Generate ECDH Key Pair (Felix)', desc: 'P-256 curve, for shared key derivation' },
    { title: 'Generate ECDSA Key Pair (Felix)', desc: 'P-256 curve, for signature verification' },
    { title: 'Keys Ready', desc: 'All key pairs generated and stored' },
];

const SIGNCRYPT_STEPS = [
    { title: 'Sign message with Mawuli\'s ECDSA private key', desc: 'SHA-256 hash, P-256 curve → raw signature bytes' },
    { title: 'Append signature to plaintext', desc: 'Bundle = [msg_len(4B)] + message + signature' },
    { title: 'Derive shared secret via ECDH', desc: 'Mawuli\'s ECDH private key + Felix\'s ECDH public key → raw shared secret' },
    { title: 'Derive AES-256-GCM key via HKDF', desc: 'SHA-256, salt = random 16B → 256-bit symmetric key' },
    { title: 'Encrypt bundle with AES-256-GCM', desc: 'Random 96-bit IV, authenticated encryption → ciphertext + auth tag' },
    { title: 'Pack final bundle', desc: 'JSON: { iv, salt, ciphertext } → Base64 encoded' },
];

const UNSIGNCRYPT_STEPS = [
    { title: 'Decode & unpack bundle', desc: 'Base64 → JSON → iv, salt, ciphertext' },
    { title: 'Derive shared secret via ECDH', desc: 'Felix\'s ECDH private key + Mawuli\'s ECDH public key → shared secret' },
    { title: 'Re-derive AES-GCM key via HKDF', desc: 'Using same salt, deterministic key reproduction' },
    { title: 'Decrypt with AES-256-GCM', desc: 'Authenticated decryption — tag mismatch → immediate failure' },
    { title: 'Unpack: extract message + signature', desc: 'Read msg_len prefix, split buffer accordingly' },
    { title: 'Verify ECDSA signature', desc: 'Mawuli\'s ECDSA public key, SHA-256 → accept or reject' },
];

function renderSteps(containerId, steps, activeIndex) {
    const container = document.getElementById(containerId);
    if (!container) return;
    container.innerHTML = steps.map((s, i) => {
        let cls = 'step-item';
        let numContent = i + 1;
        if (i < activeIndex) { cls += ' done'; numContent = '✓'; }
        if (i === activeIndex) { cls += ' active'; }
        return `
      <div class="${cls}">
        <div class="step-num">${numContent}</div>
        <div class="step-content">
          <div class="step-title">${s.title}</div>
          <div class="step-desc">${s.desc}</div>
        </div>
      </div>`;
    }).join('');
}

async function animateSteps(containerId, steps, delayMs = 420) {
    for (let i = 0; i < steps.length; i++) {
        renderSteps(containerId, steps, i);
        await new Promise(r => setTimeout(r, delayMs));
    }
    renderSteps(containerId, steps, steps.length); // all done
}

// ── Tab switching ──────────────────────────────────────────────────────────
document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
        document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
        btn.classList.add('active');
        document.getElementById(btn.dataset.tab).classList.add('active');
    });
});

// ── 1. KEY GENERATION ──────────────────────────────────────────────────────
document.getElementById('btn-keygen').addEventListener('click', async () => {
    const btn = document.getElementById('btn-keygen');
    btn.disabled = true;
    btn.innerHTML = '<div class="spinner active"></div> Generating…';

    hideBanner('keygen-banner');
    renderSteps('keygen-steps', KEYGEN_STEPS, 0);

    try {
        const t0 = performance.now();

        // Mawuli ECDH
        const mawuliECDH = await crypto.subtle.generateKey(
            { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey']);
        state.mawuli.privEncKey = mawuliECDH.privateKey;
        state.mawuli.pubEncKey = mawuliECDH.publicKey;
        renderSteps('keygen-steps', KEYGEN_STEPS, 1);
        await sleep(350);

        // Mawuli ECDSA
        const mawuliECDSA = await crypto.subtle.generateKey(
            { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
        state.mawuli.privSigKey = mawuliECDSA.privateKey;
        state.mawuli.pubSigKey = mawuliECDSA.publicKey;
        renderSteps('keygen-steps', KEYGEN_STEPS, 2);
        await sleep(350);

        // Felix ECDH
        const felixECDH = await crypto.subtle.generateKey(
            { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey']);
        state.felix.privEncKey = felixECDH.privateKey;
        state.felix.pubEncKey = felixECDH.publicKey;
        renderSteps('keygen-steps', KEYGEN_STEPS, 3);
        await sleep(350);

        // Felix ECDSA
        const felixECDSA = await crypto.subtle.generateKey(
            { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
        state.felix.privSigKey = felixECDSA.privateKey;
        state.felix.pubSigKey = felixECDSA.publicKey;
        renderSteps('keygen-steps', KEYGEN_STEPS, 4);
        await sleep(350);

        renderSteps('keygen-steps', KEYGEN_STEPS, 5);
        const elapsed = (performance.now() - t0).toFixed(1);

        // Export for display
        const [aPub, aPriv, aSPub, aSPriv, bPub, bPriv, bSPub, bSPriv] = await Promise.all([
            exportPubKey(state.mawuli.pubEncKey), exportPrivKey(state.mawuli.privEncKey),
            exportPubKey(state.mawuli.pubSigKey), exportPrivKey(state.mawuli.privSigKey),
            exportPubKey(state.felix.pubEncKey), exportPrivKey(state.felix.privEncKey),
            exportPubKey(state.felix.pubSigKey), exportPrivKey(state.felix.privSigKey),
        ]);

        // Display Mawuli
        setMonoBox('mawuli-ecdh-pub', shortKey(aPub), 'populated');
        setMonoBox('mawuli-ecdh-priv', shortKey(aPriv), 'populated');
        setMonoBox('mawuli-ecdsa-pub', shortKey(aSPub), 'populated');
        setMonoBox('mawuli-ecdsa-priv', shortKey(aSPriv), 'populated');
        // Display Felix
        setMonoBox('felix-ecdh-pub', shortKey(bPub), 'populated');
        setMonoBox('felix-ecdh-priv', shortKey(bPriv), 'populated');
        setMonoBox('felix-ecdsa-pub', shortKey(bSPub), 'populated');
        setMonoBox('felix-ecdsa-priv', shortKey(bSPriv), 'populated');

        // Enable next steps
        document.getElementById('btn-signcrypt').disabled = false;
        document.getElementById('btn-unsigncrypt').disabled = true;
        document.getElementById('btn-tamper').disabled = true;
        state.signcryptedBundle = null;

        showBanner('keygen-banner', 'success', 'Keys Generated Successfully',
            `4 key pairs created in ${elapsed}ms — ECDH + ECDSA for both Mawuli and Felix.`);

    } catch (e) {
        showBanner('keygen-banner', 'error', 'Key Generation Failed', e.message);
    } finally {
        btn.disabled = false;
        btn.innerHTML = '🔑 Generate Key Pairs';
    }
});

// ── 2. SIGNCRYPT ───────────────────────────────────────────────────────────
document.getElementById('btn-signcrypt').addEventListener('click', async () => {
    const msg = document.getElementById('msg-input').value.trim();
    if (!msg) { showToast('Please enter a message to signcrypt.', 'error'); return; }
    if (!state.mawuli.privSigKey) { showToast('Generate keys first!', 'error'); return; }

    const btn = document.getElementById('btn-signcrypt');
    btn.disabled = true;
    btn.innerHTML = '<div class="spinner active"></div> Signcrypting…';
    hideBanner('signcrypt-banner');

    try {
        const t0 = performance.now();

        // Step 1: Sign with Mawuli's ECDSA private key
        renderSteps('signcrypt-steps', SIGNCRYPT_STEPS, 0);
        const msgBuf = str2buf(msg);
        const sigBuf = await crypto.subtle.sign(
            { name: 'ECDSA', hash: 'SHA-256' }, state.mawuli.privSigKey, msgBuf);
        await sleep(300);

        // Step 2: Bundle = [msg_len 4B LE] + msgBuf + sigBuf
        renderSteps('signcrypt-steps', SIGNCRYPT_STEPS, 1);
        const msgLen = new Uint8Array(4);
        new DataView(msgLen.buffer).setUint32(0, msgBuf.length, true);
        const bundle = new Uint8Array(4 + msgBuf.length + sigBuf.byteLength);
        bundle.set(msgLen, 0);
        bundle.set(msgBuf, 4);
        bundle.set(new Uint8Array(sigBuf), 4 + msgBuf.length);
        await sleep(300);

        // Step 3: ECDH shared secret
        renderSteps('signcrypt-steps', SIGNCRYPT_STEPS, 2);
        const salt = randomBytes(16);
        const sharedKey = await crypto.subtle.deriveKey(
            { name: 'ECDH', public: state.felix.pubEncKey },
            state.mawuli.privEncKey,
            { name: 'HKDF' }, false, ['deriveKey']
        );
        await sleep(300);

        // Step 4: HKDF → AES-GCM key
        renderSteps('signcrypt-steps', SIGNCRYPT_STEPS, 3);
        const aesKey = await crypto.subtle.deriveKey(
            { name: 'HKDF', hash: 'SHA-256', salt: salt, info: str2buf('signcryption-v1') },
            sharedKey,
            { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
        );
        await sleep(300);

        // Step 5: Encrypt
        renderSteps('signcrypt-steps', SIGNCRYPT_STEPS, 4);
        const iv = randomBytes(12);
        const cipherBuf = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv }, aesKey, bundle);
        await sleep(300);

        // Step 6: Pack
        renderSteps('signcrypt-steps', SIGNCRYPT_STEPS, 5);
        state.signcryptedBundle = {
            iv: buf2b64(iv),
            salt: buf2b64(salt),
            ciphertext: buf2b64(cipherBuf),
        };
        state.tamperedBundle = null;
        await sleep(300);

        renderSteps('signcrypt-steps', SIGNCRYPT_STEPS, 6);
        const elapsed = (performance.now() - t0).toFixed(1);

        const packed = JSON.stringify(state.signcryptedBundle);
        setMonoBox('ciphertext-output', packed.substring(0, 200) + '…', 'populated');

        // Store full bundle for copy
        document.getElementById('ciphertext-output').dataset.full = packed;

        document.getElementById('btn-unsigncrypt').disabled = false;
        document.getElementById('btn-tamper').disabled = false;

        showBanner('signcrypt-banner', 'success', 'Signcryption Successful',
            `Message signed with ECDSA & encrypted with AES-256-GCM in ${elapsed}ms. Ciphertext is ${cipherBuf.byteLength} bytes.`);

    } catch (e) {
        showBanner('signcrypt-banner', 'error', 'Signcryption Failed', e.message);
        renderSteps('signcrypt-steps', SIGNCRYPT_STEPS, 0);
    } finally {
        btn.disabled = false;
        btn.innerHTML = '🔒 Signcrypt';
    }
});

// ── 3. UNSIGNCRYPT ─────────────────────────────────────────────────────────
document.getElementById('btn-unsigncrypt').addEventListener('click', async () => unsigncrypt(false));
document.getElementById('btn-unsigncrypt-tampered').addEventListener('click', async () => unsigncrypt(true));

async function unsigncrypt(useTampered) {
    const bundle = useTampered ? state.tamperedBundle : state.signcryptedBundle;
    if (!bundle) {
        showToast(useTampered ? 'Simulate tampering first!' : 'Signcrypt a message first!', 'error');
        return;
    }
    const btnId = useTampered ? 'btn-unsigncrypt-tampered' : 'btn-unsigncrypt';
    const btn = document.getElementById(btnId);
    btn.disabled = true;
    btn.innerHTML = `<div class="spinner active"></div> ${useTampered ? 'Verifying Tampered…' : 'Unsigncrypting…'}`;

    hideBanner('unsigncrypt-banner');
    hideBanner('tamper-banner');

    try {
        const t0 = performance.now();

        // Step 1: Unpack
        renderSteps('unsigncrypt-steps', UNSIGNCRYPT_STEPS, 0);
        const iv = b642buf(bundle.iv);
        const salt = b642buf(bundle.salt);
        const cipherBuf = b642buf(bundle.ciphertext);
        await sleep(300);

        // Step 2: ECDH
        renderSteps('unsigncrypt-steps', UNSIGNCRYPT_STEPS, 1);
        const sharedKey2 = await crypto.subtle.deriveKey(
            { name: 'ECDH', public: state.mawuli.pubEncKey },
            state.felix.privEncKey,
            { name: 'HKDF' }, false, ['deriveKey']
        );
        await sleep(300);

        // Step 3: HKDF
        renderSteps('unsigncrypt-steps', UNSIGNCRYPT_STEPS, 2);
        const aesKey2 = await crypto.subtle.deriveKey(
            { name: 'HKDF', hash: 'SHA-256', salt, info: str2buf('signcryption-v1') },
            sharedKey2,
            { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
        );
        await sleep(300);

        // Step 4: Decrypt (throws if tampered)
        renderSteps('unsigncrypt-steps', UNSIGNCRYPT_STEPS, 3);
        let plainBundle;
        try {
            plainBundle = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey2, cipherBuf);
        } catch (decErr) {
            // AES-GCM auth tag mismatch
            const elapsed = (performance.now() - t0).toFixed(1);
            if (useTampered) {
                showBanner('tamper-banner', 'error', '🛡️ Tampering Detected! AES-GCM Authentication Failed',
                    `The AES-GCM authentication tag did not match. The ciphertext was modified — decryption aborted after ${elapsed}ms.\n\nThis is the first line of defense: even before signature verification, AES-GCM's built-in authentication rejects any tampered ciphertext.`);
            } else {
                showBanner('unsigncrypt-banner', 'error', 'Decryption Failed', decErr.message);
            }
            return;
        }
        await sleep(300);

        // Step 5: Unpack bundle → msg + sig
        renderSteps('unsigncrypt-steps', UNSIGNCRYPT_STEPS, 4);
        const plainArr = new Uint8Array(plainBundle);
        const msgLen = new DataView(plainArr.buffer).getUint32(0, true);
        const recvMsgBuf = plainArr.slice(4, 4 + msgLen);
        const recvSigBuf = plainArr.slice(4 + msgLen);
        const recvMsg = buf2str(recvMsgBuf);
        await sleep(300);

        // Step 6: Verify ECDSA
        renderSteps('unsigncrypt-steps', UNSIGNCRYPT_STEPS, 5);
        const valid = await crypto.subtle.verify(
            { name: 'ECDSA', hash: 'SHA-256' }, state.mawuli.pubSigKey, recvSigBuf, recvMsgBuf);
        await sleep(300);

        renderSteps('unsigncrypt-steps', UNSIGNCRYPT_STEPS, 6);
        const elapsed = (performance.now() - t0).toFixed(1);

        setMonoBox('decrypted-output', recvMsg, valid ? 'success' : 'error');
        setMonoBox('verify-status',
            valid ? '✅  SIGNATURE VALID — Message is authentic and unmodified'
                : '❌  SIGNATURE INVALID — Message authenticity cannot be confirmed',
            valid ? 'success' : 'error');

        if (useTampered) {
            if (valid) {
                showBanner('tamper-banner', 'warn', 'Unexpected: Signature Valid on Tampered Data',
                    'This should not happen — please retry tampering.');
            } else {
                showBanner('tamper-banner', 'error', '🛡️ Authentication Failed — Signature Invalid',
                    `Decryption succeeded (the ciphertext wasn't modified enough to break GCM tag), but the ECDSA signature verification failed in ${elapsed}ms. The message has been tampered with.`);
            }
        } else {
            showBanner('unsigncrypt-banner', valid ? 'success' : 'error',
                valid ? '✅ Unsigncryption Successful — Message Authentic'
                    : '❌ Signature Verification Failed',
                valid
                    ? `Recovered message in ${elapsed}ms. Decryption and signature verification both passed.\n\nRecovered: "${recvMsg}"`
                    : `Message recovered but the ECDSA signature is invalid! This message was NOT sent by Mawuli.`
            );
        }

    } catch (e) {
        showBanner(useTampered ? 'tamper-banner' : 'unsigncrypt-banner', 'error', 'Error', e.message);
    } finally {
        btn.disabled = false;
        btn.innerHTML = useTampered ? '🔓 Unsigncrypt Tampered' : '🔓 Unsigncrypt';
    }
}

// ── 4. TAMPER SIMULATION ────────────────────────────────────────────────────
document.getElementById('btn-tamper').addEventListener('click', () => {
    if (!state.signcryptedBundle) { showToast('Signcrypt a message first! Go to the Signcrypt tab first.', 'error'); return; }

    // Flip some bytes in the middle of ciphertext
    const ctBytes = b642buf(state.signcryptedBundle.ciphertext);
    const mid = Math.floor(ctBytes.length / 2);
    ctBytes[mid] ^= 0xFF;
    ctBytes[mid + 1] ^= 0xAA;
    ctBytes[mid + 2] ^= 0x55;

    state.tamperedBundle = {
        iv: state.signcryptedBundle.iv,
        salt: state.signcryptedBundle.salt,
        ciphertext: buf2b64(ctBytes),
    };

    document.getElementById('btn-unsigncrypt-tampered').disabled = false;

    const tamperBox = document.getElementById('tampered-ct-output');
    if (tamperBox) {
        tamperBox.textContent = JSON.stringify(state.tamperedBundle).substring(0, 200) + '…';
        tamperBox.className = 'mono-box error';
    }

    showBanner('tamper-banner', 'warn', '⚠️ Tampering Simulated',
        `3 bytes at position ${mid}–${mid + 2} of the ciphertext have been flipped (XOR 0xFF, 0xAA, 0x55). Now attempt to unsigncrypt to see detection.`);

    showToast('Ciphertext tampered! Now click "Unsigncrypt Tampered".', 'info');
});

// ── Copy buttons ─────────────────────────────────────────────────────────
document.querySelectorAll('.copy-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        const targetId = btn.dataset.copy;
        const el = document.getElementById(targetId);
        const text = el.dataset.full || el.textContent;
        copyToClipboard(text);
    });
});

// ── Helpers ──────────────────────────────────────────────────────────────
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

// ── Init ─────────────────────────────────────────────────────────────────
(function init() {
    // Disable buttons that require keys
    document.getElementById('btn-signcrypt').disabled = true;
    document.getElementById('btn-unsigncrypt').disabled = true;
    document.getElementById('btn-tamper').disabled = true;
    document.getElementById('btn-unsigncrypt-tampered').disabled = true;

    // Render empty step lists
    renderSteps('keygen-steps', KEYGEN_STEPS, -1);
    renderSteps('signcrypt-steps', SIGNCRYPT_STEPS, -1);
    renderSteps('unsigncrypt-steps', UNSIGNCRYPT_STEPS, -1);
})();
