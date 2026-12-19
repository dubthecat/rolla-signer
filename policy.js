// signer/policy.js — WHAT the agent signer will sign. Pure functions: no I/O, no clock, no keys.
//
// The engine asks; the signer decides. Every rule here holds even if the engine is fully compromised, because the
// engine only supplies the typed data — the agent's binding (owner, desk) is part of its key derivation, the caps and
// the kill switch come from the measured policy or from the OWNER's own signature, and the price bound is read by the
// signer over its own RPC connections (signer/chain.js).
//
// Rules, in the order they are checked (cheap → expensive):
//   type      primaryType 'Order' with exactly the RollaDesk Order fields; nothing else (no raw messages exist in the API)
//   domain    exactly { name 'RollaDesk', version '1', chainId, verifyingContract }, on the allow-list, and the agent's
//             own bound desk
//   user      message.user is the agent's bound owner
//   shape     uint256 fields in range, amount > 0, pool an address
//   deadline  now < deadline ≤ now + maxDeadlineSec
//   nonce     unique per agent; its time part (lib/desk.js newNonce: ms × 1e6 + random) within ±nonceWindowSec of now,
//             which bounds what must be remembered
//   killed    no owner (or admin) kill in force
//   rate      ≤ ratePerMinute per agent, ≤ globalRatePerMinute in total
//   caps      notional ≤ the agent's per-order cap, and its rolling 24 h signed notional + this ≤ its daily cap
//             (notional = collateral moved: a buy's amount; a sell's quoted proceeds)
//   limit     present (> 0); the pool is the desk's registered book for (marketId, outcome) as the CHAIN says (and,
//             if configured, deployed by an allow-listed factory); limit ≥ the pool's own quote × (1 − maxSlippageBps)
//   move      optional: the pool's spot price has not moved more than maxPriceMoveBps over the last lookbackBlocks
//             (a pre-trade pump the attacker then sells into)
import { ORDER_TYPES, DESK_DOMAIN_NAME, DESK_DOMAIN_VERSION } from './eip712.js';

const U256 = (1n << 256n) - 1n;
const lc = (s) => String(s || '').toLowerCase();
const isAddr = (s) => /^0x[0-9a-fA-F]{40}$/.test(String(s || ''));
const WEI = 10n ** 18n;
const usdToWei = (x) => BigInt(Math.round(Number(x) * 1e6)) * (WEI / 1000000n);
const big = (x, d = 0n) => { if (x == null || x === '') return d; try { return BigInt(x); } catch { return d; } };

export const DEFAULT_POLICY = {
  desks: [],                    // [{ chainId, address }] — the only RollaDesk domains it will ever sign for
  maxOrderUsd: 100,             // ceiling per order (collateral is rUSD, 18 decimals, 1 rUSD = $1)
  maxDayUsd: 1000,              // ceiling per agent per rolling 24 h
  defaultOrderUsd: null,        // an agent's caps until its owner signs its own (null = the ceiling)
  defaultDayUsd: null,
  maxDeadlineSec: 300,
  nonceWindowSec: 600,
  maxSlippageBps: 500,          // limit may be at most 5 % under the pool's own quote
  rpcAgreeBps: 100,             // independent RPCs must agree within 1 %
  maxPriceMoveBps: 0,           // 0 = off
  lookbackBlocks: 0,
  ratePerMinute: 6,
  globalRatePerMinute: 120,
  poolFactories: [],            // optional: pools must be deployed by one of these (RollaBinsFactoryV2.isPool)
  admins: [],                   // may kill / resume the whole signer (never set caps, never sign)
  rpcHosts: [],                 // allow-listed RPC hostnames (measured); the URLs with their API keys come as secrets
  minRpcs: 2,                   // distinct allow-listed hosts the signer must use
  controlMaxAgeSec: 600,
};

/// the policy as numbers the checks use (bigints in collateral wei)
export function normalizePolicy(raw = {}) {
  const p = { ...DEFAULT_POLICY, ...raw };
  const maxOrder = raw.maxOrder != null ? big(raw.maxOrder) : usdToWei(p.maxOrderUsd);
  const maxDay = raw.maxDay != null ? big(raw.maxDay) : usdToWei(p.maxDayUsd);
  const defOrder = p.defaultOrderUsd != null ? usdToWei(p.defaultOrderUsd) : maxOrder;
  const defDay = p.defaultDayUsd != null ? usdToWei(p.defaultDayUsd) : maxDay;
  return {
    desks: (p.desks || []).map((d) => ({ chainId: Number(d.chainId), address: lc(d.address) })).filter((d) => d.chainId > 0 && isAddr(d.address)),
    maxOrder, maxDay, defOrder: defOrder < maxOrder ? defOrder : maxOrder, defDay: defDay < maxDay ? defDay : maxDay,
    maxDeadlineSec: Number(p.maxDeadlineSec), nonceWindowSec: Number(p.nonceWindowSec), maxSlippageBps: Number(p.maxSlippageBps),
    rpcAgreeBps: Number(p.rpcAgreeBps), maxPriceMoveBps: Number(p.maxPriceMoveBps), lookbackBlocks: Number(p.lookbackBlocks),
    ratePerMinute: Number(p.ratePerMinute), globalRatePerMinute: Number(p.globalRatePerMinute),
    poolFactories: (p.poolFactories || []).map(lc).filter(isAddr), admins: (p.admins || []).map(lc).filter(isAddr),
    controlMaxAgeSec: Number(p.controlMaxAgeSec),
    rpcHosts: (p.rpcHosts || []).map(lc), minRpcs: Number(p.minRpcs),
  };
}

/// the RPC URLs (secrets: they carry API keys) must be https, on the measured host allow-list, and from enough distinct hosts
export function checkRpcUrls(urls, cfg) {
  const hosts = new Set();
  for (const u of urls) {
    let x; try { x = new URL(u); } catch { return `bad RPC URL`; }
    if (x.protocol !== 'https:') return 'RPC URLs must be https:// (TLS must end inside the enclave)';
    if (cfg.rpcHosts.length && !cfg.rpcHosts.includes(lc(x.hostname))) return `RPC host ${x.hostname} is not on the policy's rpcHosts allow-list`;
    hosts.add(lc(x.hostname));
  }
  if (hosts.size < cfg.minRpcs) return `the policy needs at least ${cfg.minRpcs} distinct RPC hosts, got ${hosts.size}`;
  return null;
}

export const refuse = (code, why) => ({ ok: false, refused: true, code, why });
export const deskAllowed = (cfg, chainId, address) => cfg.desks.some((d) => d.chainId === Number(chainId) && d.address === lc(address));

/// the caps in force for an agent: its owner's own (never above the ceiling), else the defaults
export function capsFor(agent, cfg) {
  const o = agent?.caps || {};
  const pick = (v, def, ceil) => { const x = big(v, 0n); const c = x > 0n ? x : def; return c < ceil ? c : ceil; };
  return { maxOrder: pick(o.maxOrder, cfg.defOrder, cfg.maxOrder), maxDay: pick(o.maxDay, cfg.defDay, cfg.maxDay) };
}
export const spent24h = (ledger = [], nowMs) => ledger.filter((e) => nowMs - e.at < 86400e3).reduce((s, e) => s + big(e.notional), 0n);

/**
 * staticCheck(typedData, agent, cfg, nowMs) → { ok: true, order } | refusal
 * Everything that needs no chain read and no mutable state except the agent record.
 */
export function staticCheck(td, agent, cfg, nowMs) {
  if (!agent) return refuse('unknown-agent', 'no key for this agent on this signer');
  if (!td || typeof td !== 'object') return refuse('type', 'not typed data');
  if (td.primaryType !== 'Order') return refuse('type', `refusing to sign ${td.primaryType || 'untyped data'}: only RollaDesk Orders`);
  const types = td.types || {};
  for (const k of Object.keys(types)) if (k !== 'Order' && k !== 'EIP712Domain') return refuse('type', `unexpected type ${k}`);
  const want = ORDER_TYPES.Order; const got = types.Order;
  if (!Array.isArray(got) || got.length !== want.length || got.some((f, i) => f?.name !== want[i].name || f?.type !== want[i].type)) return refuse('type', 'the Order type is not the RollaDesk Order');
  if (types.EIP712Domain) {
    const ok = ['name', 'version', 'chainId', 'verifyingContract'];
    if (types.EIP712Domain.length !== 4 || types.EIP712Domain.some((f, i) => f?.name !== ok[i])) return refuse('domain', 'unexpected EIP712Domain fields');
  }
  const d = td.domain || {};
  const extra = Object.keys(d).filter((k) => !['name', 'version', 'chainId', 'verifyingContract'].includes(k));
  if (extra.length) return refuse('domain', `unexpected domain field ${extra[0]}`);
  if (d.name !== DESK_DOMAIN_NAME || d.version !== DESK_DOMAIN_VERSION) return refuse('domain', 'not the RollaDesk domain');
  if (!isAddr(d.verifyingContract) || !deskAllowed(cfg, d.chainId, d.verifyingContract)) return refuse('domain', 'desk not on the signer allow-list');
  if (Number(d.chainId) !== Number(agent.chainId) || lc(d.verifyingContract) !== lc(agent.desk)) return refuse('desk', "not this agent's desk");
  const m = td.message || {};
  if (lc(m.user) !== lc(agent.owner) || !isAddr(m.user)) return refuse('user', "the order's user is not this agent's owner");
  if (!isAddr(m.pool)) return refuse('shape', 'pool is not an address');
  if (typeof m.buy !== 'boolean') return refuse('shape', 'buy must be a boolean');
  const o = { user: m.user, pool: m.pool, buy: m.buy };
  for (const k of ['marketId', 'outcome', 'amount', 'limit', 'deadline', 'nonce']) {
    const s = typeof m[k] === 'bigint' ? m[k] : (typeof m[k] === 'string' && /^\d{1,78}$/.test(m[k])) || (typeof m[k] === 'number' && Number.isSafeInteger(m[k]) && m[k] >= 0) ? BigInt(m[k]) : null;
    if (s == null || s < 0n || s > U256) return refuse('shape', `${k} is not a uint256`);
    o[k] = s;
  }
  if (o.amount === 0n) return refuse('shape', 'amount is zero');
  const now = BigInt(Math.floor(nowMs / 1000));
  if (o.deadline <= now) return refuse('deadline', 'deadline already passed');
  if (o.deadline > now + BigInt(cfg.maxDeadlineSec)) return refuse('deadline', `deadline more than ${cfg.maxDeadlineSec} s away`);
  const nonceMs = Number(o.nonce / 1000000n);
  if (!(Math.abs(nonceMs - nowMs) <= cfg.nonceWindowSec * 1000)) return refuse('nonce', 'nonce is not a fresh time-based nonce');
  if (o.limit === 0n) return refuse('limit', 'no minimum out (limit = 0)');
  return { ok: true, order: o };
}

/// mutable-state checks: kill, rate, nonce reuse
export function stateCheck(order, agent, state, cfg, nowMs) {
  if (state.globalKilled) return refuse('killed', 'the signer-wide kill switch is on');
  if (agent.killed) return refuse('killed', "the owner's kill switch is on for this agent");
  const recent = (agent.recent || []).filter((t) => nowMs - t < 60e3);
  if (recent.length >= cfg.ratePerMinute) return refuse('rate', `more than ${cfg.ratePerMinute} orders a minute`);
  const all = (state.recent || []).filter((t) => nowMs - t < 60e3);
  if (all.length >= cfg.globalRatePerMinute) return refuse('rate', 'signer-wide rate limit');
  if (agent.nonces && Object.prototype.hasOwnProperty.call(agent.nonces, order.nonce.toString())) return refuse('nonce', 'nonce already signed');
  return { ok: true };
}

/// caps against the notional this order can move (`proceeds`: the quoted collateral of a sell)
export function capCheck(order, agent, cfg, nowMs, proceeds = 0n) {
  const notional = order.buy ? order.amount : (proceeds > order.limit ? proceeds : order.limit);
  const caps = capsFor(agent, cfg);
  if (notional > caps.maxOrder) return refuse('cap-order', `order notional over the per-order cap`);
  if (spent24h(agent.ledger, nowMs) + notional > caps.maxDay) return refuse('cap-day', 'over the rolling 24 h cap');
  return { ok: true, notional };
}

/**
 * marketCheck(order, reads, cfg) — reads are what the signer's own RPCs said:
 *   { bookPool, isPool (bool|null), quoteOut (bigint, the strictest of the RPCs), spotNow?, spotThen? }
 */
export function marketCheck(order, r, cfg) {
  if (!r || !r.bookPool || /^0x0{40}$/i.test(r.bookPool)) return refuse('pool', 'no book registered on the desk for this outcome');
  if (lc(r.bookPool) !== lc(order.pool)) return refuse('pool', "the order's pool is not the desk's registered book");
  if (cfg.poolFactories.length && r.isPool !== true) return refuse('pool', 'pool not deployed by an allow-listed factory');
  if (!(r.quoteOut > 0n)) return refuse('price', 'the pool quotes nothing for this amount');
  const floor = (r.quoteOut * BigInt(10000 - cfg.maxSlippageBps)) / 10000n;
  if (order.limit < floor) return refuse('limit', `minimum out is more than ${cfg.maxSlippageBps / 100}% under the pool's own quote`);
  if (cfg.maxPriceMoveBps > 0 && cfg.lookbackBlocks > 0) {
    if (!(r.spotNow > 0n) || !(r.spotThen > 0n)) return refuse('price', 'could not read the price history');
    const hi = r.spotNow > r.spotThen ? r.spotNow : r.spotThen; const lo = r.spotNow > r.spotThen ? r.spotThen : r.spotNow;
    if ((hi - lo) * 10000n > lo * BigInt(cfg.maxPriceMoveBps)) return refuse('price', `the pool's price moved more than ${cfg.maxPriceMoveBps / 100}% in the last ${cfg.lookbackBlocks} blocks`);
  }
  return { ok: true };
}
