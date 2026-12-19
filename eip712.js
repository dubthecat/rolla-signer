// signer/eip712.js — the ONLY typed data the agent signer will sign, and the owner-signed control messages it accepts.
//
// The signer is built from this folder alone (its image is measured), so it keeps its own copy of the RollaDesk
// `Order` type instead of importing lib/desk.js. signer/attest.test.mjs fails the build if the two ever drift.

export const ORDER_TYPES = {
  Order: [
    { name: 'user', type: 'address' }, { name: 'marketId', type: 'uint256' }, { name: 'outcome', type: 'uint256' }, { name: 'pool', type: 'address' },
    { name: 'buy', type: 'bool' }, { name: 'amount', type: 'uint256' }, { name: 'limit', type: 'uint256' }, { name: 'deadline', type: 'uint256' }, { name: 'nonce', type: 'uint256' },
  ],
};
export const DESK_DOMAIN_NAME = 'RollaDesk';
export const DESK_DOMAIN_VERSION = '1';

/// An owner's (or the signer admin's) instruction to the signer: kill, resume, or set this agent's own caps.
/// Signed by the agent's bound owner with their wallet, so a compromised engine cannot forge or undo it.
///   agentId   the bot id, or '*' for a signer-wide instruction (admin only)
///   action    'kill' | 'resume' | 'policy'
///   maxOrder / maxDay   collateral wei; used by 'policy' (0 = keep the signer's default)
///   issuedAt  unix seconds; must be fresh and strictly later than the last control accepted for this agent
export const CONTROL_TYPES = {
  SignerControl: [
    { name: 'agentId', type: 'string' }, { name: 'owner', type: 'address' }, { name: 'action', type: 'string' },
    { name: 'maxOrder', type: 'uint256' }, { name: 'maxDay', type: 'uint256' }, { name: 'issuedAt', type: 'uint256' },
  ],
};
export const CONTROL_DOMAIN = (chainId) => ({ name: 'RollaAgentSigner', version: '1', chainId: Number(chainId) });

/// JSON transport: bigints as decimal strings, both ways
export const toJson = (v) => JSON.parse(JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? x.toString() : x)));
