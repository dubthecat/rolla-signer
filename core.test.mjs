// signer/core.test.mjs — the agent signer's policy, end to end through the real core (dev key provider, mocked chain).
import test from 'node:test';
import assert from 'node:assert/strict';
import { recoverTypedDataAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { createSignerCore, keyPath } from './core.js';
import { createDevProvider } from './providers/dev.js';
import { createMemoryStore } from './store.js';
import { CONTROL_TYPES, CONTROL_DOMAIN } from './eip712.js';
import { CHAIN_ID, DESK, POOL, OWNER, OWNER_PK, OTHER, OTHER_PK, ADMIN, ADMIN_PK, E18, T0, POLICY, mockChain, orderTd } from './fixtures.mjs';

const AGENT = 'bot_alpha1';
function setup({ policy = POLICY, chain = mockChain(), store = createMemoryStore() } = {}) {
  let t = T0; const clock = { now: () => t, set: (x) => { t = x; }, add: (ms) => { t += ms; } };
  const provider = createDevProvider({ env: { SIGNER_DEV: '1' }, seed: 'test-seed' });
  const core = createSignerCore({ provider, chain, policy, store, now: clock.now });
  return { core, clock, chain, store, provider };
}
async function registered(o = {}) { const s = setup(o); const r = await s.core.registerKey({ agentId: AGENT, owner: OWNER, chainId: CHAIN_ID, desk: DESK }); assert.equal(r.ok, true, r.why); return { ...s, address: r.address }; }
const control = async (pk, c, chainId = CHAIN_ID) => {
  const msg = { maxOrder: 0n, maxDay: 0n, ...c, issuedAt: BigInt(c.issuedAt) };
  return { control: { ...msg, maxOrder: String(msg.maxOrder), maxDay: String(msg.maxDay), issuedAt: String(msg.issuedAt) }, signature: await privateKeyToAccount(pk).signTypedData({ domain: CONTROL_DOMAIN(chainId), types: CONTROL_TYPES, primaryType: 'SignerControl', message: msg }), chainId };
};
const nowSec = (clock) => Math.floor(clock.now() / 1000);

test('happy path: the signature recovers to the agent address, which the key path binds to owner + desk', async () => {
  const { core, address, clock } = await registered();
  const td = orderTd({ now: clock.now() });
  const r = await core.sign({ agentId: AGENT, typedData: td });
  assert.equal(r.ok, true, r.why);
  const m = td.message;
  const who = await recoverTypedDataAddress({ domain: td.domain, types: td.types, primaryType: 'Order', message: { ...m, marketId: BigInt(m.marketId), outcome: BigInt(m.outcome), amount: BigInt(m.amount), limit: BigInt(m.limit), deadline: BigInt(m.deadline), nonce: BigInt(m.nonce) }, signature: r.signature });
  assert.equal(who.toLowerCase(), address);
  // deterministic: re-registering returns the same key; another owner gets a different key; a rebind is refused
  assert.equal((await core.registerKey({ agentId: AGENT, owner: OWNER, chainId: CHAIN_ID, desk: DESK })).address, address);
  const conflict = await core.registerKey({ agentId: AGENT, owner: OTHER, chainId: CHAIN_ID, desk: DESK });
  assert.equal(conflict.code, 'conflict');
  assert.notEqual(keyPath({ chainId: CHAIN_ID, desk: DESK, owner: OWNER, agentId: AGENT }), keyPath({ chainId: CHAIN_ID, desk: DESK, owner: OTHER, agentId: AGENT }));
  const s2 = setup(); const r2 = await s2.core.registerKey({ agentId: AGENT, owner: OTHER, chainId: CHAIN_ID, desk: DESK });
  assert.notEqual(r2.address, address);
});

test('restart: the same provider seed + sealed state re-derives the same address and remembers nonces', async () => {
  const store = createMemoryStore();
  const a = await registered({ store });
  const td = orderTd({ now: a.clock.now() });
  assert.equal((await a.core.sign({ agentId: AGENT, typedData: td })).ok, true);
  const b = setup({ store });
  const r = await b.core.registerKey({ agentId: AGENT, owner: OWNER, chainId: CHAIN_ID, desk: DESK });
  assert.equal(r.address, a.address);
  assert.equal((await b.core.sign({ agentId: AGENT, typedData: td })).code, 'nonce');
});

test('refuses anything that is not a RollaDesk Order', async () => {
  const { core, clock } = await registered();
  const n = clock.now();
  const grant = { ...orderTd({ now: n }), primaryType: 'SessionGrant', types: { SessionGrant: [{ name: 'user', type: 'address' }] } };
  assert.equal((await core.sign({ agentId: AGENT, typedData: grant })).code, 'type');
  const extraType = orderTd({ now: n }); extraType.types.Permit = [{ name: 'x', type: 'uint256' }];
  assert.equal((await core.sign({ agentId: AGENT, typedData: extraType })).code, 'type');
  const reordered = orderTd({ now: n }); reordered.types.Order = [...reordered.types.Order].reverse();
  assert.equal((await core.sign({ agentId: AGENT, typedData: reordered })).code, 'type');
  assert.equal((await core.sign({ agentId: AGENT, typedData: '0xdeadbeef' })).code, 'type');
  assert.equal((await core.sign({ agentId: AGENT, typedData: null })).code, 'type');
});

test('refuses a wrong domain or a desk that is not the agent\'s', async () => {
  const { core, clock } = await registered();
  const n = clock.now();
  for (const domain of [{ verifyingContract: '0x3333333333333333333333333333333333333333' }, { chainId: 1 }, { name: 'Permit2' }, { version: '2' }, { salt: '0x' + '00'.repeat(32) }]) {
    const r = await core.sign({ agentId: AGENT, typedData: orderTd({ now: n, domain }) });
    assert.equal(r.refused, true); assert.ok(['domain', 'desk'].includes(r.code), JSON.stringify(domain));
  }
});

test('refuses an order whose user is not the bound owner', async () => {
  const { core, clock } = await registered();
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), user: OTHER }) })).code, 'user');
});

test('refuses an unknown agent', async () => {
  const { core, clock } = await registered();
  assert.equal((await core.sign({ agentId: 'nobody_99', typedData: orderTd({ now: clock.now() }) })).code, 'unknown-agent');
});

test('per-order and rolling 24 h caps (buys by amount, sells by quoted proceeds)', async () => {
  const { core, clock } = await registered();
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), amount: 51n * E18 }) })).code, 'cap-order');
  // sell 120 shares → quoted proceeds 60 > 50 cap
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), buy: false, amount: 120n * E18 }) })).code, 'cap-order');
  for (let i = 0; i < 2; i++) assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), amount: 50n * E18 }) })).ok, true);
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), amount: 30n * E18 }) })).code, 'cap-day');   // 100 + 30 > 120
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), amount: 20n * E18 }) })).ok, true);           // exactly 120
  clock.add(86400e3 + 1000);
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), amount: 50n * E18 }) })).ok, true);           // window rolled
});

test('deadline must be in the future and within maxDeadlineSec', async () => {
  const { core, clock } = await registered();
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), deadlineIn: -1 }) })).code, 'deadline');
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), deadlineIn: 0 }) })).code, 'deadline');
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), deadlineIn: 301 }) })).code, 'deadline');
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), deadlineIn: 300 }) })).ok, true);
});

test('nonce: never reused, and must be a fresh time-based nonce', async () => {
  const { core, clock } = await registered();
  const td = orderTd({ now: clock.now() });
  assert.equal((await core.sign({ agentId: AGENT, typedData: td })).ok, true);
  assert.equal((await core.sign({ agentId: AGENT, typedData: td })).code, 'nonce');
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), nonce: 5n }) })).code, 'nonce');
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), nonce: BigInt(clock.now() + 3600e3) * 1000000n }) })).code, 'nonce');
});

test('limit: missing, zero, or looser than maxSlippageBps under the signer\'s own quote is refused', async () => {
  const { core, clock } = await registered();
  const n = clock.now();
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: n, limit: 0n }) })).code, 'limit');
  const noLimit = orderTd({ now: n }); delete noLimit.message.limit;
  assert.equal((await core.sign({ agentId: AGENT, typedData: noLimit })).code, 'shape');
  // quote for 10 collateral = 20 shares; floor at 5 % = 19
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: n, limit: 18n * E18 }) })).code, 'limit');
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: n, limit: 19n * E18 }) })).ok, true);
  // sells: 10 shares → 5 collateral; floor 4.75
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: n, buy: false, limit: 4n * E18 }) })).code, 'limit');
});

test('pool: must be the desk\'s registered book as the chain says; chain trouble refuses', async () => {
  const a = await registered({ chain: mockChain({ bookPool: '0x9999999999999999999999999999999999999999' }) });
  assert.equal((await a.core.sign({ agentId: AGENT, typedData: orderTd({ now: a.clock.now() }) })).code, 'pool');
  const b = await registered({ chain: mockChain({ bookPool: '0x0000000000000000000000000000000000000000' }) });
  assert.equal((await b.core.sign({ agentId: AGENT, typedData: orderTd({ now: b.clock.now() }) })).code, 'pool');
  const c = await registered({ chain: mockChain({ fail: 'RPCs disagree on the quote' }) });
  const r = await c.core.sign({ agentId: AGENT, typedData: orderTd({ now: c.clock.now() }) });
  assert.equal(r.code, 'chain'); assert.match(r.why, /disagree/);
  const d = await registered({ chain: mockChain({ out: () => 0n }) });
  assert.equal((await d.core.sign({ agentId: AGENT, typedData: orderTd({ now: d.clock.now() }) })).code, 'price');
});

test('rate limit per agent', async () => {
  const { core, clock } = await registered();
  for (let i = 0; i < 5; i++) assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), amount: E18 }) })).ok, true);
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), amount: E18 }) })).code, 'rate');
  clock.add(61e3);
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), amount: E18 }) })).ok, true);
});

test('owner-signed kill switch: only the owner, only fresh, never replayed; resume needs a newer message', async () => {
  const { core, clock } = await registered();
  const t = nowSec(clock);
  assert.equal((await core.control(await control(OTHER_PK, { agentId: AGENT, owner: OTHER, action: 'kill', issuedAt: t }))).code, 'signature');
  const forged = await control(OTHER_PK, { agentId: AGENT, owner: OWNER, action: 'kill', issuedAt: t });
  assert.equal((await core.control(forged)).code, 'signature');
  assert.equal((await core.control(await control(OWNER_PK, { agentId: AGENT, owner: OWNER, action: 'kill', issuedAt: t - 3600 }))).code, 'stale');
  const kill = await control(OWNER_PK, { agentId: AGENT, owner: OWNER, action: 'kill', issuedAt: t });
  assert.equal((await core.control(kill)).ok, true);
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now() }) })).code, 'killed');
  assert.equal((await core.control(kill)).code, 'stale');                                  // replay
  assert.equal((await core.control(await control(OWNER_PK, { agentId: AGENT, owner: OWNER, action: 'resume', issuedAt: t }))).code, 'stale');
  clock.add(2000);
  assert.equal((await core.control(await control(OWNER_PK, { agentId: AGENT, owner: OWNER, action: 'resume', issuedAt: t + 1 }))).ok, true);
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now() }) })).ok, true);
});

test('owner caps bind the engine; admin kill is signer-wide but admins cannot set caps', async () => {
  const { core, clock } = await registered();
  const t = nowSec(clock);
  assert.equal((await core.control(await control(OWNER_PK, { agentId: AGENT, owner: OWNER, action: 'policy', maxOrder: 5n * E18, maxDay: 8n * E18, issuedAt: t }))).ok, true);
  await core.registerKey({ agentId: AGENT, owner: OWNER, chainId: CHAIN_ID, desk: DESK, caps: { maxOrder: String(50n * E18), maxDay: String(120n * E18) } });   // engine tries to raise
  assert.equal((await core.status(AGENT)).maxOrder, String(5n * E18));
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), amount: 6n * E18 }) })).code, 'cap-order');
  assert.equal((await core.control(await control(ADMIN_PK, { agentId: '*', owner: ADMIN, action: 'policy', issuedAt: t }))).code, 'bad-request');
  assert.equal((await core.control(await control(OWNER_PK, { agentId: '*', owner: OWNER, action: 'kill', issuedAt: t }))).code, 'signature');
  assert.equal((await core.control(await control(ADMIN_PK, { agentId: '*', owner: ADMIN, action: 'kill', issuedAt: t }))).ok, true);
  assert.equal((await core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), amount: E18 }) })).code, 'killed');
});

test('concurrent signs never overshoot the daily cap', async () => {
  const { core, clock } = await registered();
  const rs = await Promise.all(Array.from({ length: 5 }, () => core.sign({ agentId: AGENT, typedData: orderTd({ now: clock.now(), amount: 40n * E18 }) })));
  assert.equal(rs.filter((r) => r.ok).length, 3);   // 3 × 40 = 120
  assert.equal(rs.filter((r) => r.code === 'cap-day').length, 2);
});

test('registerKey refuses desks off the allow-list', async () => {
  const { core } = setup();
  assert.equal((await core.registerKey({ agentId: AGENT, owner: OWNER, chainId: CHAIN_ID, desk: POOL })).code, 'domain');
  assert.equal((await core.registerKey({ agentId: 'x', owner: OWNER, chainId: CHAIN_ID, desk: DESK })).code, 'bad-request');
});

test('dev provider refuses to run without SIGNER_DEV=1', () => {
  assert.throws(() => createDevProvider({ env: {} }), /SIGNER_DEV=1/);
  assert.throws(() => createDevProvider({ env: { SIGNER_DEV: 'true' } }), /SIGNER_DEV=1/);
});
