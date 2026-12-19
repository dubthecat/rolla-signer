// signer/attest.js — what an attestation from the agent signer binds, and how anyone checks it.
//
// Shared by the signer (it builds the report data it asks the TEE to quote) and by every verifier: the engine's
// drop-in client (engine/agent-signer-client.js) and, later, the owner's browser before it signs a grant.
//
// REPORT DATA. A TDX quote carries 64 bytes chosen by the code inside the enclave. We put sha256 of a short,
// unambiguous statement in the first 32 bytes (the rest is zero):
//   key:          rolla-agent-signer/v1|key|<agentId>|<owner>|<chainId>|<desk>|<address>|<policyHash>
//   attestation:  rolla-agent-signer/v1|nonce|<nonce>|<policyHash>
// so a valid quote over it says "code with THIS measurement, running in a genuine TDX VM, derived THIS address for
// THIS agent of THIS owner on THIS desk, under THIS policy".
//
// DSTACK (Phala Cloud) CHECKS, in order — the platform's own documented recipe
// (https://docs.phala.com/phala-cloud/attestation/verifying-attestation):
//   1. the quote's report data is ours (computed here, never taken from the response)
//   2. the quote is genuine: Intel DCAP signature chain, TCB status (delegated to `quoteVerifier` — a dstack-verifier
//      you run, or Phala's verify API; see docs/AGENT-SIGNER.md) and the TD is not in debug mode (checked here too)
//   3. the RTMR3 event log replays to the quote's RTMR3, each event's digest recomputed from its payload
//   4. the 'compose-hash' event (sha256 of app-compose.json: images by digest + measured config) equals the pinned
//      measurement; optionally the OS image (MRTD, RTMR0–2) and the app id equal theirs
import crypto from 'node:crypto';

export const REPORT_PREFIX = 'rolla-agent-signer/v1';
const lc = (s) => String(s || '').toLowerCase();
const sha256hex = (s) => crypto.createHash('sha256').update(s).digest('hex');

/// sha256 of the canonical policy JSON (sorted keys): pinned or displayed by verifiers
export function policyHash(policy) {
  const canon = (v) => (Array.isArray(v) ? v.map(canon) : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon(v[k])])) : typeof v === 'bigint' ? v.toString() : v);
  return sha256hex(JSON.stringify(canon(policy)));
}
export const keyStatement = ({ agentId, owner, chainId, desk, address, policy }) => `${REPORT_PREFIX}|key|${agentId}|${lc(owner)}|${Number(chainId)}|${lc(desk)}|${lc(address)}|${policy}`;
export const nonceStatement = ({ nonce, policy }) => `${REPORT_PREFIX}|nonce|${nonce}|${policy}`;
/// 32 bytes (hex, no 0x) the enclave asks the TEE to quote
export const reportDataFor = (statement) => sha256hex(statement);

// ---- TDX quote v4/v5 (TD 1.0 body): the fields we read ---------------------------------------------------------------
// header 48 bytes, then the TD report body: tee_tcb_svn 16 | mrseam 48 | mrsignerseam 48 | seam_attributes 8 |
// td_attributes 8 | xfam 8 | mrtd 48 | mrconfigid 48 | mrowner 48 | mrownerconfig 48 | rtmr0..3 48 each | report_data 64
const BODY = 48;
const F = { tdAttributes: [120, 8], mrtd: [136, 48], rtmr0: [328, 48], rtmr1: [376, 48], rtmr2: [424, 48], rtmr3: [472, 48], reportData: [520, 64] };
export function parseTdxQuote(hex) {
  const b = Buffer.from(String(hex).replace(/^0x/, ''), 'hex');
  if (b.length < BODY + 584) throw new Error('quote too short');
  const version = b.readUInt16LE(0); if (version !== 4 && version !== 5) throw new Error(`unsupported quote version ${version}`);
  const teeType = b.readUInt32LE(4); if (teeType !== 0x81) throw new Error('not a TDX quote');
  const out = { version };
  for (const [k, [o, n]] of Object.entries(F)) out[k] = b.subarray(BODY + o, BODY + o + n).toString('hex');
  out.debug = (b[BODY + F.tdAttributes[0]] & 1) === 1;   // TUD.DEBUG is bit 0 of td_attributes
  return out;
}

// ---- dstack RTMR3 event log -------------------------------------------------------------------------------------
const DSTACK_EVENT = 0x08000001;
const eventDigest = (name, payloadHex) => {
  const t = Buffer.alloc(4); t.writeUInt32LE(DSTACK_EVENT);
  return crypto.createHash('sha384').update(Buffer.concat([t, Buffer.from(':'), Buffer.from(String(name)), Buffer.from(':'), Buffer.from(String(payloadHex || ''), 'hex')])).digest('hex');
};
/// replay the RTMR3 events (each digest recomputed from its payload) → { rtmr3, events: { name → payloadHex } }
export function replayRtmr3(eventLog) {
  const log = typeof eventLog === 'string' ? JSON.parse(eventLog) : eventLog;
  if (!Array.isArray(log)) throw new Error('event log');
  let mr = Buffer.alloc(48); const events = {};
  for (const e of log) {
    if (Number(e.imr) !== 3) continue;
    if (Number(e.event_type) !== DSTACK_EVENT) throw new Error('unexpected RTMR3 event type');
    const d = eventDigest(e.event, e.event_payload);
    if (lc(e.digest) !== d) throw new Error(`RTMR3 event '${e.event}' digest does not match its payload`);
    mr = crypto.createHash('sha384').update(Buffer.concat([mr, Buffer.from(d, 'hex')])).digest();
    if (Object.prototype.hasOwnProperty.call(events, e.event)) events[e.event] = null; else events[e.event] = lc(e.event_payload);   // duplicates are ambiguous
  }
  return { rtmr3: mr.toString('hex'), events };
}

/**
 * verifyAttestation(att, { statement, expect, quoteVerifier }) → { ok: true, measurement } | { ok: false, why }
 *   att        what the signer returned: { platform: 'dstack', quote, eventLog } | { platform: 'dev', ... }
 *   statement  the statement the verifier EXPECTS (built locally from what it asked for)
 *   expect     { measurement: '<compose hash hex>' (or a list, for an upgrade's overlap), appId?, os?: { mrtd, rtmr0, rtmr1, rtmr2 }, allowDev?: false }
 *   quoteVerifier(quoteHex) → Promise<boolean>   Intel signature chain + TCB; required for dstack
 */
export async function verifyAttestation(att, { statement, expect = {}, quoteVerifier = null } = {}) {
  const no = (why) => ({ ok: false, why });
  if (!att || typeof att !== 'object') return no('no attestation');
  const want = reportDataFor(statement);
  if (att.platform === 'dev') {
    if (!expect.allowDev) return no('the signer is the DEV provider (not a TEE) and this client does not allow dev attestations');
    if (lc(att.reportData) !== want) return no('dev attestation is for a different statement');
    return { ok: true, measurement: 'dev', dev: true };
  }
  if (att.platform !== 'dstack') return no(`unsupported attestation platform ${att.platform}`);
  if (!expect.measurement) return no('no pinned measurement (AGENT_SIGNER_MEASUREMENT) — refusing to trust any signer');
  if (typeof quoteVerifier !== 'function') return no('no quote verifier configured — refusing to trust an unverified quote');
  let q; try { q = parseTdxQuote(att.quote); } catch (e) { return no(`bad quote: ${e.message}`); }
  if (q.reportData !== want + '0'.repeat(64)) return no('the quote is not over the expected statement (report data mismatch)');
  if (q.debug) return no('the TD runs in debug mode');
  let r; try { r = replayRtmr3(att.eventLog); } catch (e) { return no(`bad event log: ${e.message}`); }
  if (r.rtmr3 !== q.rtmr3) return no('the event log does not replay to the quoted RTMR3');
  const compose = r.events['compose-hash'];
  if (!compose) return no('no single compose-hash event in RTMR3');
  // a list (array or comma-separated) lets verifiers accept old + new measurement across an upgrade
  const pinned = (Array.isArray(expect.measurement) ? expect.measurement : String(expect.measurement).split(',')).map((m) => lc(m).trim().replace(/^0x/, '')).filter(Boolean);
  if (!pinned.includes(compose)) return no(`measurement mismatch: the signer runs compose ${compose.slice(0, 16)}…, pinned ${pinned.map((m) => m.slice(0, 16) + '…').join(', ')}`);
  if (expect.appId && r.events['app-id'] !== lc(expect.appId).replace(/^0x/, '')) return no('app id mismatch');
  if (expect.os) for (const k of ['mrtd', 'rtmr0', 'rtmr1', 'rtmr2']) if (expect.os[k] && lc(expect.os[k]).replace(/^0x/, '') !== q[k]) return no(`OS image mismatch (${k})`);
  let genuine = false; try { genuine = await quoteVerifier(att.quote); } catch { genuine = false; }
  if (!genuine) return no('the quote did not verify (Intel signature chain / TCB)');
  return { ok: true, measurement: compose };
}
