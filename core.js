// signer/core.js — the agent signer: keys that never leave the enclave, and a policy on what they sign.
//
// Platform-neutral. Everything platform-specific comes in through the PROVIDER (signer/providers/*):
//   provider.name                      'dstack' | 'dev'
//   provider.deriveKey(path) → '0x…'   a deterministic secp256k1 key for `path`, bound to the enclave's identity
//                                      (dstack: the app's KMS-derived key; it never exists outside the TEE)
//   provider.attest(reportDataHex)     → attestation object (signer/attest.js verifies it)
//   provider.sealingKey() → Buffer(32) the key that seals persisted state (signer/store.js)
// and the chain reader (signer/chain.js) for the price bound, the store, and the clock — all injected, so the tests
// run the real core.
//
// KEY BINDING. An agent's key path is rolla/agent-signer/v1/<chainId>/<desk>/<owner>/<agentId>. The owner and desk are
// part of the derivation, so asking for "the same agent under another owner" yields a DIFFERENT key — one the real
// owner never granted. Nothing the engine sends can re-point an existing key at someone else's money.
import { privateKeyToAccount } from 'viem/accounts';
import { recoverTypedDataAddress } from 'viem';
import { ORDER_TYPES, CONTROL_TYPES, CONTROL_DOMAIN, DESK_DOMAIN_NAME, DESK_DOMAIN_VERSION } from './eip712.js';
import { normalizePolicy, staticCheck, stateCheck, capCheck, marketCheck, capsFor, spent24h, deskAllowed, refuse } from './policy.js';
import { policyHash, keyStatement, nonceStatement, reportDataFor } from './attest.js';

const lc = (s) => String(s || '').toLowerCase();
const isAddr = (s) => /^0x[0-9a-fA-F]{40}$/.test(String(s || ''));
const AGENT_ID = /^[A-Za-z0-9_-]{4,64}$/;
export const keyPath = ({ chainId, desk, owner, agentId }) => `rolla/agent-signer/v1/${Number(chainId)}/${lc(desk)}/${lc(owner)}/${agentId}`;

export function createSignerCore({ provider, chain, policy = {}, store, now = () => Date.now(), log = () => {} }) {
  if (!provider) throw new Error('no key provider');
  const cfg = normalizePolicy(policy);
  const pHash = policyHash(policy);
  let S = null;
  let lock = Promise.resolve();
  const serial = (fn) => { const p = lock.then(fn, fn); lock = p.catch(() => {}); return p; };
  const blank = () => ({ agents: {}, globalKilled: false, lastGlobalControl: 0, recent: [] });
  const load = async () => { if (!S) { S = (await store.load()) || blank(); S.agents = S.agents || {}; S.recent = S.recent || []; } return S; };
  const prune = (a, t) => {
    a.ledger = (a.ledger || []).filter((e) => t - e.at < 86400e3);
    a.recent = (a.recent || []).filter((x) => t - x < 60e3);
    const n = {}; for (const [k, exp] of Object.entries(a.nonces || {})) if (exp > t) n[k] = exp; a.nonces = n;
  };
  const save = () => store.save(S);
  const accountFor = async (a) => privateKeyToAccount(await provider.deriveKey(keyPath(a)));

  return {
    policy: cfg, policyHash: pHash, provider: provider.name,

    /// derive (or re-derive) an agent's key; returns its address and an attestation binding it. Idempotent.
    registerKey: (req) => serial(async () => {
      const { agentId, owner, chainId, desk, caps = null } = req || {};
      if (!AGENT_ID.test(String(agentId || ''))) return refuse('bad-request', 'bad agent id');
      if (!isAddr(owner) || !isAddr(desk)) return refuse('bad-request', 'owner and desk must be addresses');
      if (!deskAllowed(cfg, chainId, desk)) return refuse('domain', 'desk not on the signer allow-list');
      await load();
      const cur = S.agents[agentId];
      if (cur && (lc(cur.owner) !== lc(owner) || lc(cur.desk) !== lc(desk) || Number(cur.chainId) !== Number(chainId))) return refuse('conflict', 'this agent id is already bound to another owner or desk');
      const a = cur || { agentId, owner: lc(owner), chainId: Number(chainId), desk: lc(desk), caps: null, capsBy: null, killed: false, lastControl: 0, ledger: [], nonces: {}, recent: [] };
      const acct = await accountFor(a);
      if (cur && lc(cur.address) !== lc(acct.address)) return refuse('key', 'derived key does not match the recorded address (enclave identity changed?)');
      a.address = lc(acct.address);
      // the engine may suggest caps (never above the ceiling); once the OWNER has set caps, only the owner can change them
      if (caps && a.capsBy !== 'owner') { a.caps = { maxOrder: String(caps.maxOrder ?? '0'), maxDay: String(caps.maxDay ?? '0') }; a.capsBy = 'engine'; }
      S.agents[agentId] = a; await save();
      if (!cur) log(`[signer] new agent key ${agentId} → ${a.address}`);
      const statement = keyStatement({ agentId, owner, chainId, desk, address: a.address, policy: pHash });
      const attestation = await provider.attest(reportDataFor(statement));
      return { ok: true, address: a.address, attestation, policyHash: pHash, statement };
    }),

    /// sign a RollaDesk Order for an agent, or refuse with a reason
    sign: (req) => serial(async () => {
      const { agentId, typedData } = req || {};
      await load(); const t = now();
      const a = S.agents[String(agentId || '')];
      const st = staticCheck(typedData, a, cfg, t); if (!st.ok) return st;
      const order = st.order;
      prune(a, t); S.recent = S.recent.filter((x) => t - x < 60e3);
      const sc = stateCheck(order, a, S, cfg, t); if (!sc.ok) return sc;
      if (order.buy) { const c0 = capCheck(order, a, cfg, t); if (!c0.ok) return c0; }   // fail fast before RPC reads
      let reads; try { reads = await chain.read(order, a.desk); } catch (e) { return refuse('chain', `price check unavailable: ${e.message}`); }
      const mc = marketCheck(order, reads, cfg); if (!mc.ok) return mc;
      const cc = capCheck(order, a, cfg, t, order.buy ? 0n : reads.quoteOut); if (!cc.ok) return cc;
      const acct = await accountFor(a);
      if (lc(acct.address) !== a.address) return refuse('key', 'derived key does not match the recorded address');
      // signed over OUR canonical types and the agent's bound domain — never over what the request carried
      const domain = { name: DESK_DOMAIN_NAME, version: DESK_DOMAIN_VERSION, chainId: a.chainId, verifyingContract: a.desk };
      const signature = await acct.signTypedData({ domain, types: ORDER_TYPES, primaryType: 'Order', message: order });
      a.ledger.push({ at: t, notional: cc.notional.toString(), nonce: order.nonce.toString() });
      a.nonces[order.nonce.toString()] = t + 2 * cfg.nonceWindowSec * 1000;
      a.recent.push(t); S.recent.push(t);
      await save();
      return { ok: true, signature, address: a.address };
    }),

    /// owner-signed (or admin-signed, agentId '*') kill / resume / policy
    control: (req) => serial(async () => {
      const { control: c, signature, chainId } = req || {};
      if (!c || typeof c !== 'object') return refuse('bad-request', 'no control message');
      if (!cfg.desks.some((d) => d.chainId === Number(chainId))) return refuse('domain', 'chain not on the signer allow-list');
      const msg = { agentId: String(c.agentId || ''), owner: c.owner, action: String(c.action || ''), maxOrder: BigInt(c.maxOrder || 0), maxDay: BigInt(c.maxDay || 0), issuedAt: BigInt(c.issuedAt || 0) };
      if (!['kill', 'resume', 'policy'].includes(msg.action)) return refuse('bad-request', 'action must be kill, resume or policy');
      if (!isAddr(msg.owner)) return refuse('bad-request', 'owner');
      const t = now(); const age = Math.floor(t / 1000) - Number(msg.issuedAt);
      if (age > cfg.controlMaxAgeSec || age < -60) return refuse('stale', 'control message is not fresh');
      let signer; try { signer = await recoverTypedDataAddress({ domain: CONTROL_DOMAIN(chainId), types: CONTROL_TYPES, primaryType: 'SignerControl', message: msg, signature }); } catch { return refuse('signature', 'bad signature'); }
      if (lc(signer) !== lc(msg.owner)) return refuse('signature', 'not signed by the named owner');
      await load();
      if (msg.agentId === '*') {
        if (!cfg.admins.includes(lc(signer))) return refuse('signature', 'not a signer admin');
        if (msg.action === 'policy') return refuse('bad-request', 'admins cannot set caps');
        if (Number(msg.issuedAt) <= S.lastGlobalControl) return refuse('stale', 'an equal or newer signer-wide control was already applied');
        S.globalKilled = msg.action === 'kill'; S.lastGlobalControl = Number(msg.issuedAt); await save();
        log(`[signer] signer-wide ${msg.action} by ${signer}`);
        return { ok: true, globalKilled: S.globalKilled };
      }
      const a = S.agents[msg.agentId];
      if (!a) return refuse('unknown-agent', 'no key for this agent on this signer');
      if (lc(a.owner) !== lc(signer)) return refuse('signature', "not signed by this agent's owner");
      if (Number(msg.issuedAt) <= (a.lastControl || 0)) return refuse('stale', 'an equal or newer control was already applied');
      if (msg.action === 'kill') a.killed = true;
      else if (msg.action === 'resume') a.killed = false;
      else { a.caps = { maxOrder: msg.maxOrder.toString(), maxDay: msg.maxDay.toString() }; a.capsBy = 'owner'; }
      a.lastControl = Number(msg.issuedAt); await save();
      log(`[signer] ${msg.agentId} ${msg.action} by its owner`);
      return { ok: true, killed: a.killed, caps: capsFor(a, cfg) };
    }),

    /// a fresh attestation over the caller's nonce (liveness + measurement + policy)
    async attestation(nonce) {
      const n = String(nonce || ''); if (!/^[A-Za-z0-9_-]{8,128}$/.test(n)) return refuse('bad-request', 'nonce: 8–128 url-safe characters');
      const statement = nonceStatement({ nonce: n, policy: pHash });
      return { ok: true, attestation: await provider.attest(reportDataFor(statement)), policyHash: pHash, statement, provider: provider.name };
    },

    /// what anyone may know about an agent: address, caps, spend, kill state (never key material)
    async status(agentId) {
      await load(); const a = S.agents[String(agentId || '')]; if (!a) return null; const t = now(); const caps = capsFor(a, cfg);
      return { agentId: a.agentId, address: a.address, owner: a.owner, chainId: a.chainId, desk: a.desk, killed: !!a.killed || !!S.globalKilled, capsBy: a.capsBy, maxOrder: caps.maxOrder.toString(), maxDay: caps.maxDay.toString(), spent24h: spent24h(a.ledger, t).toString() };
    },
  };
}
