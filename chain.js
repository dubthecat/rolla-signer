// signer/chain.js — the signer's OWN view of the chain, for the price bound (signer/policy.js marketCheck).
//
// Runs inside the enclave and talks to RPC endpoints over HTTPS: TLS ends inside the TEE, so the host (and our engine)
// can neither read nor rewrite the answers. A single RPC provider could still lie, so the signer asks EVERY configured
// endpoint (use independent providers) and requires them to agree: the registered book must be identical, and the
// quotes must agree within rpcAgreeBps. It then uses the HIGHEST quote — the strictest floor for the order's limit —
// so a provider that under-reports cannot loosen the bound.
import { createPublicClient, http } from 'viem';

const DESK = [
  { type: 'function', name: 'bookOf', stateMutability: 'view', inputs: [{ type: 'uint256' }, { type: 'uint256' }], outputs: [{ type: 'tuple', components: [{ name: 'pool', type: 'address' }, { name: 'token', type: 'address' }] }] },
];
const POOL = [
  { type: 'function', name: 'quote', stateMutability: 'view', inputs: [{ type: 'bool' }, { type: 'uint256' }], outputs: [{ type: 'tuple', components: [{ name: 'usedIn', type: 'uint256' }, { name: 'amountOut', type: 'uint256' }, { name: 'newSqrtP', type: 'uint256' }, { name: 'lpCut', type: 'uint256' }, { name: 'bookCut', type: 'uint256' }, { name: 'protocolCut', type: 'uint256' }, { name: 'feeBps', type: 'uint256' }, { name: 'surgeBps', type: 'uint256' }, { name: 'refund', type: 'uint256' }, { name: 'manager', type: 'address' }] }] },
  { type: 'function', name: 'sqrtP', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint256' }] },
];
const FACTORY = [{ type: 'function', name: 'isPool', stateMutability: 'view', inputs: [{ type: 'address' }], outputs: [{ type: 'bool' }] }];
const lc = (s) => String(s || '').toLowerCase();

/**
 * createChainReader({ rpcUrls | clients, cfg })
 *   clients  [{ readContract({address, abi, functionName, args, blockNumber?}), getBlockNumber() }] (tests inject these)
 * read(order, desk) → { bookPool, isPool, quoteOut, spotNow, spotThen } — throws when the RPCs disagree or fail
 */
export function createChainReader({ rpcUrls = [], clients = null, cfg }) {
  const cs = clients || rpcUrls.map((url) => createPublicClient({ transport: http(url, { timeout: 8000, retryCount: 1 }) }));
  if (!cs.length) throw new Error('the signer needs at least one RPC (SIGNER_RPC_URLS) for its price check');
  const all = (f) => Promise.all(cs.map(f));
  return {
    async read(order, desk) {
      const books = await all((c) => c.readContract({ address: desk, abi: DESK, functionName: 'bookOf', args: [order.marketId, order.outcome] }));
      const pools = new Set(books.map((b) => lc(b.pool ?? b[0])));
      if (pools.size !== 1) throw new Error('RPCs disagree on the registered book');
      const bookPool = [...pools][0];
      const out = { bookPool, isPool: null, quoteOut: 0n, spotNow: 0n, spotThen: 0n };
      if (bookPool !== lc(order.pool)) return out;       // policy refuses it; no need to read more
      if (cfg.poolFactories.length) {
        const oks = await all(async (c) => { for (const f of cfg.poolFactories) if (await c.readContract({ address: f, abi: FACTORY, functionName: 'isPool', args: [order.pool] })) return true; return false; });
        out.isPool = oks.every(Boolean);
      }
      const qs = await all((c) => c.readContract({ address: order.pool, abi: POOL, functionName: 'quote', args: [!order.buy, order.amount] }));
      const outs = qs.map((q) => BigInt(q.amountOut ?? q[1]));
      const hi = outs.reduce((a, b) => (b > a ? b : a), 0n); const lo = outs.reduce((a, b) => (b < a ? b : a), hi);
      if (hi > 0n && (hi - lo) * 10000n > hi * BigInt(cfg.rpcAgreeBps)) throw new Error('RPCs disagree on the quote');
      out.quoteOut = hi;
      if (cfg.maxPriceMoveBps > 0 && cfg.lookbackBlocks > 0) {
        const c = cs[0]; const bn = await c.getBlockNumber(); const then = bn > BigInt(cfg.lookbackBlocks) ? bn - BigInt(cfg.lookbackBlocks) : 0n;
        const [a, b] = await Promise.all([c.readContract({ address: order.pool, abi: POOL, functionName: 'sqrtP', blockNumber: bn }), c.readContract({ address: order.pool, abi: POOL, functionName: 'sqrtP', blockNumber: then })]);
        out.spotNow = BigInt(a) * BigInt(a); out.spotThen = BigInt(b) * BigInt(b);
      }
      return out;
    },
  };
}
