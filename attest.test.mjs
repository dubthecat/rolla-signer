// signer/attest.test.mjs — attestation verification (dstack TDX quote + RTMR3 log), the dstack provider over a fake
// guest agent, the sealed store, the multi-RPC chain reader, and the Order type staying identical to lib/desk.js.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { verifyAttestation, parseTdxQuote, replayRtmr3, keyStatement, reportDataFor } from './attest.js';
import { createDstackProvider } from './providers/dstack.js';
import { createSealedStore } from './store.js';
import { createChainReader } from './chain.js';
import { normalizePolicy, checkRpcUrls } from './policy.js';
import { ORDER_TYPES } from './eip712.js';
// the site's Order type (lib/desk.js) exists only in the monorepo; in the public rolla-signer repo this check skips
const DESK_ORDER_TYPES = await import('../lib/desk.js').then((m) => m.ORDER_TYPES).catch(() => null);
import { COMPOSE, APP_ID, DESK, POOL, OWNER, CHAIN_ID, fakeGuestAgent, eventLog } from './fixtures.mjs';

const yes = async () => true;
const statementFor = (address) => keyStatement({ agentId: 'bot_1234', owner: OWNER, chainId: CHAIN_ID, desk: DESK, address, policy: 'p0' });
async function dstackAtt(opts = {}, statement = statementFor('0xabc')) {
  const p = createDstackProvider({ call: fakeGuestAgent(opts) });
  return p.attest(reportDataFor(statement));
}

test('the signer\'s Order type is byte-for-byte lib/desk.js ORDER_TYPES', { skip: DESK_ORDER_TYPES ? false : 'lib/desk.js is not in this repo' }, () => {
  assert.deepEqual(ORDER_TYPES, DESK_ORDER_TYPES);
});

test('dstack: a quote over the right statement, replaying log and pinned compose hash verifies', async () => {
  const att = await dstackAtt();
  const q = parseTdxQuote(att.quote); assert.equal(q.debug, false);
  assert.equal(replayRtmr3(att.eventLog).rtmr3, q.rtmr3);
  const v = await verifyAttestation(att, { statement: statementFor('0xabc'), expect: { measurement: COMPOSE, appId: APP_ID }, quoteVerifier: yes });
  assert.deepEqual(v, { ok: true, measurement: COMPOSE });
  // upgrade overlap: either of two pinned measurements
  assert.equal((await verifyAttestation(att, { statement: statementFor('0xabc'), expect: { measurement: `${'ee'.repeat(32)},0x${COMPOSE}` }, quoteVerifier: yes })).ok, true);
});

test('dstack: refusals — other statement, other measurement, bad quote, debug TD, broken log, no verifier, forged event', async () => {
  const att = await dstackAtt();
  const expect = { measurement: COMPOSE };
  assert.match((await verifyAttestation(att, { statement: statementFor('0xdef'), expect, quoteVerifier: yes })).why, /report data/);
  assert.match((await verifyAttestation(att, { statement: statementFor('0xabc'), expect: { measurement: 'ee'.repeat(32) }, quoteVerifier: yes })).why, /measurement mismatch/);
  assert.match((await verifyAttestation(att, { statement: statementFor('0xabc'), expect, quoteVerifier: async () => false })).why, /did not verify/);
  assert.match((await verifyAttestation(att, { statement: statementFor('0xabc'), expect, quoteVerifier: null })).why, /no quote verifier/);
  assert.match((await verifyAttestation(att, { statement: statementFor('0xabc'), expect: {}, quoteVerifier: yes })).why, /no pinned measurement/);
  assert.match((await verifyAttestation(att, { statement: statementFor('0xabc'), expect: { measurement: COMPOSE, appId: '12'.repeat(20) }, quoteVerifier: yes })).why, /app id/);
  assert.match((await verifyAttestation(await dstackAtt({ debug: true }), { statement: statementFor('0xabc'), expect, quoteVerifier: yes })).why, /debug/);
  assert.match((await verifyAttestation(await dstackAtt({ tamper: 'rtmr' }), { statement: statementFor('0xabc'), expect, quoteVerifier: yes })).why, /replay/);
  assert.match((await verifyAttestation(await dstackAtt({ tamper: 'report' }), { statement: statementFor('0xabc'), expect, quoteVerifier: yes })).why, /report data/);
  // a log claiming the pinned compose hash while keeping the genuine digest of another payload
  const log = JSON.parse(att.eventLog); const ev = log.find((e) => e.event === 'compose-hash'); ev.event_payload = 'ee'.repeat(32);
  assert.match((await verifyAttestation({ ...att, eventLog: JSON.stringify(log) }, { statement: statementFor('0xabc'), expect, quoteVerifier: yes })).why, /digest does not match/);
  // a different app (compose) behind a genuine quote
  const other = await dstackAtt({ compose: 'ab'.repeat(32) });
  assert.match((await verifyAttestation(other, { statement: statementFor('0xabc'), expect, quoteVerifier: yes })).why, /measurement mismatch/);
});

test('dev attestations are refused unless explicitly allowed', async () => {
  const att = { platform: 'dev', reportData: reportDataFor(statementFor('0xabc')) };
  assert.match((await verifyAttestation(att, { statement: statementFor('0xabc'), expect: { measurement: COMPOSE } })).why, /DEV provider/);
  assert.equal((await verifyAttestation(att, { statement: statementFor('0xabc'), expect: { allowDev: true } })).ok, true);
  assert.equal((await verifyAttestation(att, { statement: statementFor('0xdef'), expect: { allowDev: true } })).ok, false);
});

test('duplicate compose-hash events are ambiguous and refused', async () => {
  const log = eventLog([['compose-hash', COMPOSE], ['compose-hash', COMPOSE]]);
  assert.equal(replayRtmr3(log).events['compose-hash'], null);
});

test('dstack provider: deterministic keys per path, different per app; sealing key stable', async () => {
  const a = createDstackProvider({ call: fakeGuestAgent() }); const b = createDstackProvider({ call: fakeGuestAgent() });
  const c = createDstackProvider({ call: fakeGuestAgent({ appId: '99'.repeat(20) }) });
  assert.equal(await a.deriveKey('p/1'), await b.deriveKey('p/1'));
  assert.notEqual(await a.deriveKey('p/1'), await a.deriveKey('p/2'));
  assert.notEqual(await a.deriveKey('p/1'), await c.deriveKey('p/1'));
  assert.deepEqual(await a.sealingKey(), await b.sealingKey());
  assert.throws(() => createDstackProvider({ socketPath: null, call: null }), /no dstack guest-agent socket/);
});

test('sealed store: round-trips, is unreadable under another key, and refuses a tampered file', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'signer-store-')); const file = path.join(dir, 's.json');
  const k = crypto.randomBytes(32); const s = createSealedStore({ file, key: k });
  assert.equal(await s.load(), null);
  await s.save({ agents: { a: { owner: '0x1' } } });
  assert.deepEqual(await s.load(), { agents: { a: { owner: '0x1' } } });
  assert.ok(!fs.readFileSync(file, 'utf8').includes('owner'));
  await assert.rejects(createSealedStore({ file, key: crypto.randomBytes(32) }).load());
  const j = JSON.parse(fs.readFileSync(file, 'utf8')); j.ct = Buffer.from('{"agents":{}}').toString('base64'); fs.writeFileSync(file, JSON.stringify(j));
  await assert.rejects(s.load());
  fs.rmSync(dir, { recursive: true, force: true });
});

test('chain reader: every RPC must agree on the book and the quote; the strictest quote wins', async () => {
  const cfg = normalizePolicy({ desks: [{ chainId: CHAIN_ID, address: DESK }], rpcAgreeBps: 100 });
  const client = (amountOut, pool = POOL) => ({ async readContract({ functionName }) { return functionName === 'bookOf' ? { pool, token: POOL } : { usedIn: 1n, amountOut }; }, async getBlockNumber() { return 100n; } });
  const order = { marketId: 1n, outcome: 0n, pool: POOL, buy: true, amount: 10n };
  assert.equal((await createChainReader({ clients: [client(1000n), client(995n)], cfg }).read(order, DESK)).quoteOut, 1000n);
  await assert.rejects(createChainReader({ clients: [client(1000n), client(900n)], cfg }).read(order, DESK), /disagree on the quote/);
  await assert.rejects(createChainReader({ clients: [client(1000n), client(1000n, '0x9999999999999999999999999999999999999999')], cfg }).read(order, DESK), /disagree on the registered book/);
  assert.throws(() => createChainReader({ clients: [], cfg }), /at least one RPC/);
});

test('RPC URLs: https only, on the measured host allow-list, from enough distinct hosts', () => {
  const cfg = normalizePolicy({ rpcHosts: ['rpc.a.example', 'rpc.b.example'], minRpcs: 2 });
  assert.equal(checkRpcUrls(['https://rpc.a.example/k1', 'https://rpc.b.example/k2'], cfg), null);
  assert.match(checkRpcUrls(['http://rpc.a.example', 'https://rpc.b.example'], cfg), /https/);
  assert.match(checkRpcUrls(['https://rpc.a.example', 'https://evil.example'], cfg), /allow-list/);
  assert.match(checkRpcUrls(['https://rpc.a.example/1', 'https://rpc.a.example/2'], cfg), /at least 2 distinct/);
});
