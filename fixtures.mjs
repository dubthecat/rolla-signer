// signer/fixtures.mjs — test fixtures for the signer suites: a policy, a mocked chain, a fake dstack guest agent that
// produces structurally real TDX quotes and RTMR3 event logs (unsigned — the quote verifier is mocked in tests).
import crypto from 'node:crypto';
import { privateKeyToAccount } from 'viem/accounts';

export const CHAIN_ID = 46630;
export const DESK = '0x1111111111111111111111111111111111111111';
export const POOL = '0x2222222222222222222222222222222222222222';
export const OWNER_PK = '0x' + 'a1'.repeat(32);
export const OWNER = privateKeyToAccount(OWNER_PK).address;
export const OTHER_PK = '0x' + 'b2'.repeat(32);
export const OTHER = privateKeyToAccount(OTHER_PK).address;
export const ADMIN_PK = '0x' + 'c3'.repeat(32);
export const ADMIN = privateKeyToAccount(ADMIN_PK).address;
export const E18 = 10n ** 18n;
export const T0 = 1_800_000_000_000;   // fixed clock (ms)

export const POLICY = { desks: [{ chainId: CHAIN_ID, address: DESK }], maxOrderUsd: 50, maxDayUsd: 120, maxSlippageBps: 500, maxDeadlineSec: 300, nonceWindowSec: 600, ratePerMinute: 5, globalRatePerMinute: 100, admins: [ADMIN] };

/// a chain where the desk's book for any market is POOL, quoting `rate` shares per collateral (and back)
export function mockChain({ bookPool = POOL, out = (o) => (o.buy ? o.amount * 2n : o.amount / 2n), fail = null } = {}) {
  const calls = [];
  return { calls, async read(order) { calls.push(order); if (fail) throw new Error(fail); return { bookPool, isPool: null, quoteOut: out(order), spotNow: 0n, spotThen: 0n }; } };
}

let seq = 0;
export function orderTd({ now = T0, user = OWNER, buy = true, amount = 10n * E18, limit, deadlineIn = 180, nonce, pool = POOL, domain = {}, primaryType = 'Order', types } = {}) {
  const lim = limit ?? (buy ? amount * 2n * 98n / 100n : amount / 2n * 98n / 100n);
  return {
    domain: { name: 'RollaDesk', version: '1', chainId: CHAIN_ID, verifyingContract: DESK, ...domain },
    types: types || { Order: [{ name: 'user', type: 'address' }, { name: 'marketId', type: 'uint256' }, { name: 'outcome', type: 'uint256' }, { name: 'pool', type: 'address' }, { name: 'buy', type: 'bool' }, { name: 'amount', type: 'uint256' }, { name: 'limit', type: 'uint256' }, { name: 'deadline', type: 'uint256' }, { name: 'nonce', type: 'uint256' }] },
    primaryType,
    message: { user, marketId: '7', outcome: '0', pool, buy, amount: String(amount), limit: String(lim), deadline: String(Math.floor(now / 1000) + deadlineIn), nonce: String(nonce ?? (BigInt(now) * 1000000n + BigInt(++seq))) },
  };
}

// ---- fake dstack ------------------------------------------------------------------------------------------------
const EV = 0x08000001;
const digest = (name, payload) => { const t = Buffer.alloc(4); t.writeUInt32LE(EV); return crypto.createHash('sha384').update(Buffer.concat([t, Buffer.from(':'), Buffer.from(name), Buffer.from(':'), Buffer.from(payload, 'hex')])).digest('hex'); };
export function eventLog(events) {
  return [{ imr: 0, event_type: 1, digest: 'ab'.repeat(48), event: '', event_payload: '' }, ...events.map(([event, payload]) => ({ imr: 3, event_type: EV, digest: digest(event, payload), event, event_payload: payload }))];
}
export function rtmr3Of(log) { let mr = Buffer.alloc(48); for (const e of log) if (e.imr === 3) mr = crypto.createHash('sha384').update(Buffer.concat([mr, Buffer.from(e.digest, 'hex')])).digest(); return mr.toString('hex'); }
export function tdxQuote({ reportData, rtmr3, debug = false, mrtd = '11'.repeat(48) }) {
  const b = Buffer.alloc(48 + 584 + 64);
  b.writeUInt16LE(4, 0); b.writeUInt32LE(0x81, 4);
  const B = 48; if (debug) b[B + 120] = 1;
  Buffer.from(mrtd, 'hex').copy(b, B + 136); Buffer.from(rtmr3, 'hex').copy(b, B + 472);
  Buffer.from(reportData.padEnd(128, '0'), 'hex').copy(b, B + 520);
  return b.toString('hex');
}
export const COMPOSE = 'cd'.repeat(32);
export const APP_ID = 'ef'.repeat(20);
/// a dstack guest agent `call(route, body)` for createDstackProvider
export function fakeGuestAgent({ compose = COMPOSE, appId = APP_ID, secret = 'enclave-secret', debug = false, tamper = null } = {}) {
  return async (route, body) => {
    if (route === '/GetKey') return { key: crypto.createHmac('sha256', secret).update(`${appId}|${body.path}|${body.purpose}`).digest('hex'), signature_chain: [] };
    if (route === '/Info') return { app_id: appId, compose_hash: compose };
    if (route === '/GetQuote') {
      const log = eventLog([['app-id', appId], ['compose-hash', compose], ['instance-id', '00'.repeat(20)]]);
      let rd = body.report_data; if (tamper === 'report') rd = 'ff'.repeat(32);
      const q = tdxQuote({ reportData: rd, rtmr3: tamper === 'rtmr' ? '00'.repeat(48) : rtmr3Of(log), debug });
      return { quote: q, event_log: JSON.stringify(log) };
    }
    throw new Error(`unexpected route ${route}`);
  };
}
