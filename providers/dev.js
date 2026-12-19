// signer/providers/dev.js — DEVELOPMENT ONLY. NOT A TEE. NOT SECURE.
//
// Derives agent keys in-process from a seed (HMAC-SHA256(seed, path)) and "attests" with a plain, unsigned statement
// marked platform 'dev'. It exists so the signer, its policy and the engine client can be run and tested on a laptop.
// It refuses to start unless SIGNER_DEV=1, and engine/agent-signer-client.js refuses its attestations unless the
// engine explicitly sets AGENT_SIGNER_ALLOW_DEV=1. Never point real grants at a dev signer: anyone with the seed (or
// the machine) has every key.
import crypto from 'node:crypto';

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

export function createDevProvider({ env = process.env, seed = env.SIGNER_DEV_SEED || '' } = {}) {
  if (env.SIGNER_DEV !== '1') throw new Error('the dev key provider is not a TEE and refuses to run unless SIGNER_DEV=1');
  const s = seed || crypto.randomBytes(32).toString('hex');   // no seed: keys last only as long as this process
  const mac = (label) => crypto.createHmac('sha256', s).update(label).digest();
  return {
    name: 'dev',
    async deriveKey(path) {
      for (let i = 0; ; i++) { const k = mac(`key|${path}|${i}`); const n = BigInt('0x' + k.toString('hex')); if (n > 0n && n < N) return '0x' + k.toString('hex'); }
    },
    async attest(reportDataHex) { return { platform: 'dev', warning: 'DEV PROVIDER — NOT A TEE, NO SECURITY', reportData: String(reportDataHex).toLowerCase() }; },
    async sealingKey() { return mac('seal'); },
  };
}
