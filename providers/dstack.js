// signer/providers/dstack.js — keys and attestation from a dstack confidential VM (Intel TDX; Phala Cloud or
// self-hosted dstack). Talks to the guest agent over its unix socket with the same requests @phala/dstack-sdk sends
// (POST /GetKey { path, purpose, algorithm }, POST /GetQuote { report_data }, POST /Info "{}"), so the image needs
// no extra dependency.
//
// KEYS. GetKey returns a secp256k1 key the dstack KMS derives for (app_id, path, purpose): the same app always gets
// the same key for the same path, across restarts and machines, and the KMS only releases it to a CVM whose measured
// compose hash the app's owner has allowed. We hash it once more (sha256, as the SDK's toViemAccountSecure does)
// before using it as a private key. The key exists only in this process's memory inside the TD.
//
// ATTESTATION. GetQuote returns a TDX quote over our report data plus the event log; we add the compose hash and app
// id from Info for display — verifiers recompute everything from the quote and the log (signer/attest.js).
import net from 'node:net';
import fs from 'node:fs';
import crypto from 'node:crypto';

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SOCKETS = ['/var/run/dstack.sock', '/run/dstack.sock', '/var/run/dstack/dstack.sock', '/run/dstack/dstack.sock'];
export const KEY_PURPOSE = 'rolla-agent-order-signing';

/// one HTTP/1.1 request over the unix socket (Connection: close; the body is read to the end)
function rpc(socketPath, route, body, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    const payload = typeof body === 'string' ? body : JSON.stringify(body);
    const sock = net.createConnection({ path: socketPath });
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => { sock.destroy(); reject(new Error(`dstack ${route} timed out`)); }, timeoutMs);
    sock.on('connect', () => sock.write(`POST ${route} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(payload)}\r\nConnection: close\r\n\r\n${payload}`));
    sock.on('data', (d) => { buf = Buffer.concat([buf, d]); });
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
    sock.on('end', () => {
      clearTimeout(timer);
      const i = buf.indexOf('\r\n\r\n'); if (i < 0) return reject(new Error(`dstack ${route}: bad response`));
      const head = buf.subarray(0, i).toString(); const status = Number(head.split(' ')[1]);
      let bodyBuf = buf.subarray(i + 4);
      if (/transfer-encoding:\s*chunked/i.test(head)) {
        const parts = []; let p = 0;
        while (p < bodyBuf.length) { const e = bodyBuf.indexOf('\r\n', p); const n = parseInt(bodyBuf.subarray(p, e).toString(), 16); if (!n) break; parts.push(bodyBuf.subarray(e + 2, e + 2 + n)); p = e + 4 + n; }
        bodyBuf = Buffer.concat(parts);
      }
      if (status !== 200) return reject(new Error(`dstack ${route}: HTTP ${status}`));
      try { const j = JSON.parse(bodyBuf.toString()); if (j && j.error) return reject(new Error(`dstack ${route}: ${j.error}`)); resolve(j); } catch (e) { reject(e); }
    });
  });
}

const findSocket = () => SOCKETS.find((p) => { try { return fs.statSync(p).isSocket(); } catch { return false; } });

/// `call(route, body)` replaces the socket (tests)
export function createDstackProvider({ socketPath = process.env.DSTACK_SOCKET || findSocket(), call = null } = {}) {
  if (!call && !socketPath) throw new Error('no dstack guest-agent socket (is this running in a dstack CVM with /var/run/dstack.sock mounted?)');
  const req = call || ((route, body) => rpc(socketPath, route, body));
  const raw = async (path) => {
    const r = await req('/GetKey', { path, purpose: KEY_PURPOSE, algorithm: 'secp256k1' });
    const k = Buffer.from(String(r.key || '').replace(/^0x/, ''), 'hex'); if (k.length < 32) throw new Error('dstack returned a short key');
    return k;
  };
  let info = null;
  return {
    name: 'dstack',
    async deriveKey(path) {
      const k = await raw(path);
      for (let i = 0; ; i++) {
        const h = crypto.createHash('sha256').update(k).update(i ? Buffer.from([i]) : Buffer.alloc(0)).digest();
        const n = BigInt('0x' + h.toString('hex')); if (n > 0n && n < N) return '0x' + h.toString('hex');
      }
    },
    async attest(reportDataHex) {
      const rd = String(reportDataHex).replace(/^0x/, ''); if (!/^[0-9a-f]{2,128}$/i.test(rd)) throw new Error('report data');
      const q = await req('/GetQuote', { report_data: rd });
      if (!info) { try { info = await req('/Info', '{}'); } catch { info = {}; } }
      return { platform: 'dstack', quote: q.quote, eventLog: q.event_log, appId: info.app_id || null, composeHash: info.compose_hash || null, reportData: rd.toLowerCase() };
    },
    async sealingKey() { return crypto.createHash('sha256').update(await raw('rolla/agent-signer/v1/state-seal')).digest(); },
  };
}
