// signer/store.js — the signer's persisted state (agent bindings, caps, 24 h ledgers, nonces, kill flags), sealed.
//
// No private key is ever stored: keys are re-derived from the enclave on demand (signer/core.js keyPath). What is
// stored is still security-relevant (a reset ledger re-opens a daily cap), so it is AES-256-GCM sealed under the
// provider's sealing key — on dstack a KMS-derived key bound to the app, so a file copied off the host is unreadable
// and a tampered file fails authentication. ROLLBACK is the gap a file cannot close: the host can put back an OLDER
// sealed file. docs/AGENT-SIGNER.md § threat model says what that does and does not allow (the chain's grant cap and
// the desk's on-chain nonce check are unaffected; an owner's kill should also be an on-chain revoke).
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';

const MAGIC = 'rolla-agent-signer-state/v1';

export function createMemoryStore(initial = null) {
  let v = initial ? JSON.parse(JSON.stringify(initial)) : null;
  return { load: async () => (v ? JSON.parse(JSON.stringify(v)) : null), save: async (s) => { v = JSON.parse(JSON.stringify(s)); }, peek: () => v };
}

/// file store sealed with `key` (32 bytes). A file that fails to open is an error, never silently reset.
export function createSealedStore({ file, key }) {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error('sealing key must be 32 bytes');
  return {
    async load() {
      let raw; try { raw = fs.readFileSync(file, 'utf8'); } catch (e) { if (e.code === 'ENOENT') return null; throw e; }
      const j = JSON.parse(raw); if (j.magic !== MAGIC) throw new Error('not a signer state file');
      const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(j.iv, 'hex')); d.setAAD(Buffer.from(MAGIC)); d.setAuthTag(Buffer.from(j.tag, 'hex'));
      return JSON.parse(Buffer.concat([d.update(Buffer.from(j.ct, 'base64')), d.final()]).toString('utf8'));
    },
    async save(state) {
      const iv = crypto.randomBytes(12); const c = crypto.createCipheriv('aes-256-gcm', key, iv); c.setAAD(Buffer.from(MAGIC));
      const ct = Buffer.concat([c.update(JSON.stringify(state), 'utf8'), c.final()]);
      const out = JSON.stringify({ magic: MAGIC, iv: iv.toString('hex'), tag: c.getAuthTag().toString('hex'), ct: ct.toString('base64'), at: Date.now() });
      fs.mkdirSync(path.dirname(file), { recursive: true });
      const tmp = `${file}.tmp`; fs.writeFileSync(tmp, out, { mode: 0o600 }); fs.renameSync(tmp, file);
    },
  };
}
