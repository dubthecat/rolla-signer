// signer/server.js — the agent signer's HTTP API (JSON). Runs inside the enclave; see docs/AGENT-SIGNER.md.
//
//   POST /keys          (engine token)  { agentId, owner, chainId, desk, caps? } → { address, attestation, policyHash }
//   POST /sign          (engine token)  { agentId, typedData }                   → { signature, address } | 403 { refused, code, why }
//   POST /control       (owner-signed)  { control: SignerControl, signature, chainId } → kill / resume / owner caps
//   POST /kill          alias of /control
//   GET  /attestation?nonce=…           → { attestation, policyHash, statement }
//   GET  /agents/:id                    → public status (address, caps, 24 h spend, kill)
//   GET  /health                        → { ok, provider, policyHash, policy }
//
// The engine token (SIGNER_API_TOKEN) only keeps strangers from spending the rate limit; it is NOT a security
// boundary for what gets signed — the policy is, and it holds against the token's holder too.
//
// Environment (in the dstack compose file the security-relevant ones are plain, MEASURED env — see the doc):
//   SIGNER_PROVIDER   dstack | dev            SIGNER_POLICY      JSON (signer/policy.js DEFAULT_POLICY)
//   SIGNER_RPC_URLS   comma-separated, ≥ 2 independent providers recommended
//   SIGNER_STATE_FILE sealed state path       SIGNER_API_TOKEN   engine bearer token     SIGNER_PORT (8790)
import http from 'node:http';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { createSignerCore } from './core.js';
import { createChainReader } from './chain.js';
import { createSealedStore } from './store.js';
import { normalizePolicy, checkRpcUrls } from './policy.js';
import { toJson } from './eip712.js';

const MAX_BODY = 64 * 1024;
const STATUS = { 'bad-request': 400, conflict: 409, 'unknown-agent': 404, signature: 401, stale: 409 };

export function createSignerServer({ core, token = '', log = () => {} }) {
  const tok = Buffer.from(String(token));
  const authed = (req) => {
    if (!tok.length) return true;
    const h = String(req.headers.authorization || ''); const got = Buffer.from(h.startsWith('Bearer ') ? h.slice(7) : '');
    return got.length === tok.length && crypto.timingSafeEqual(got, tok);
  };
  const send = (res, code, body) => { const s = JSON.stringify(toJson(body)); res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store' }); res.end(s); };
  const reply = (res, r) => (r && r.refused ? send(res, STATUS[r.code] || 403, { refused: true, code: r.code, why: r.why }) : send(res, 200, r));
  const body = (req) => new Promise((resolve, reject) => {
    let n = 0; const parts = [];
    req.on('data', (d) => { n += d.length; if (n > MAX_BODY) { reject(new Error('body too large')); req.destroy(); } else parts.push(d); });
    req.on('end', () => { try { resolve(parts.length ? JSON.parse(Buffer.concat(parts).toString('utf8')) : {}); } catch { reject(new Error('bad json')); } });
    req.on('error', reject);
  });
  return http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://signer');
    try {
      if (req.method === 'GET' && url.pathname === '/health') return send(res, 200, { ok: true, provider: core.provider, policyHash: core.policyHash, policy: core.policy });
      if (req.method === 'GET' && url.pathname === '/attestation') return reply(res, await core.attestation(url.searchParams.get('nonce')));
      if (req.method === 'GET' && url.pathname.startsWith('/agents/')) { const s = await core.status(decodeURIComponent(url.pathname.slice(8))); return s ? send(res, 200, s) : send(res, 404, { refused: true, code: 'unknown-agent', why: 'no such agent' }); }
      if (req.method === 'POST' && (url.pathname === '/control' || url.pathname === '/kill')) return reply(res, await core.control(await body(req)));
      if (req.method === 'POST' && (url.pathname === '/keys' || url.pathname === '/sign')) {
        if (!authed(req)) return send(res, 401, { refused: true, code: 'auth', why: 'engine token required' });
        const b = await body(req);
        return reply(res, url.pathname === '/keys' ? await core.registerKey(b) : await core.sign(b));
      }
      return send(res, 404, { error: 'not found' });
    } catch (e) {
      log(`[signer] ${req.method} ${url.pathname}: ${e.message}`);
      return send(res, 400, { refused: true, code: 'bad-request', why: String(e.message || 'failed').slice(0, 200) });
    }
  });
}

async function main(env = process.env) {
  const kind = env.SIGNER_PROVIDER || 'dstack';
  const provider = kind === 'dev' ? (await import('./providers/dev.js')).createDevProvider({ env }) : (await import('./providers/dstack.js')).createDstackProvider();
  const policy = env.SIGNER_POLICY ? JSON.parse(env.SIGNER_POLICY) : {};
  const cfg = normalizePolicy(policy);
  if (!cfg.desks.length) throw new Error('SIGNER_POLICY names no desks — refusing to start a signer that can sign for nothing');
  const rpcUrls = String(env.SIGNER_RPC_URLS || '').split(',').map((s) => s.trim()).filter(Boolean);
  const bad = kind === 'dev' ? null : checkRpcUrls(rpcUrls, cfg); if (bad) throw new Error(bad);
  if (kind !== 'dev' && !env.SIGNER_API_TOKEN) console.log('[signer] WARNING: no SIGNER_API_TOKEN — anyone who can reach this port can spend its rate limit (never its policy)');
  const chain = createChainReader({ rpcUrls, cfg });
  const store = createSealedStore({ file: env.SIGNER_STATE_FILE || '/data/signer-state.json', key: await provider.sealingKey() });
  const core = createSignerCore({ provider, chain, policy, store, log: console.log });
  const port = Number(env.SIGNER_PORT || 8790);
  createSignerServer({ core, token: env.SIGNER_API_TOKEN || '', log: console.log }).listen(port, () => console.log(`[signer] ${provider.name} signer on :${port}, policy ${core.policyHash.slice(0, 16)}…, ${cfg.desks.length} desk(s), ${rpcUrls.length} RPC(s)`));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main().catch((e) => { console.error(`[signer] ${e.message}`); process.exit(1); });
