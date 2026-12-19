# rolla-signer

The enclave signer behind RollMarkets' 24/7 trading agents. It runs inside an Intel TDX confidential VM on
[Phala Cloud](https://cloud.phala.com) (dstack), holds every agent's signing key inside the enclave, and signs only what
its own policy allows. This repository is published so that anyone can check that the code the enclave proves it runs
is this code.

## What it does

A RollMarkets agent trades its owner's balance on the RollaDesk contract (Robinhood Chain) under an on-chain grant: a
session key may trade up to a cap until an expiry, and can never withdraw. For agents that trade while their owner is
offline, that session key lives here instead of on a server:

- Keys are **derived inside the enclave** per (chain, desk, owner, agent) and never leave it.
- It signs **only** a RollaDesk `Order`, for the agent's own desk, with `user` equal to the agent's owner.
- Every order passes its own policy: a near deadline and a fresh, unused nonce; a per-order and a rolling 24 h cap; the
  desk's registered pool for that outcome; and a minimum-out within the slippage bound of the pool's quote, which it
  reads itself from two independent RPC providers that must agree.
- Owners can kill, resume or lower their agent's caps with an owner-signed message.

It does not make a bad strategy good, and the on-chain grant is still the ceiling on everything.

## Verify it

1. **Rebuild the image.** `docker buildx build --output type=image,rewrite-timestamp=true --build-arg SOURCE_DATE_EPOCH=<t> .`
   with `t` = the commit time of the last commit that touched the image inputs (see `.github/workflows/image.yml`). The
   digest equals the one published by that workflow run.
2. **Check the compose file.** `docker-compose.yml` pins that image by digest and carries the whole policy (desks, caps,
   slippage bound, RPC host allow-list) as plain, measured values. dstack hashes it into the **compose hash**.
3. **Check the attestation.** The signer's `/attestation` and `/keys` answers carry a TDX quote whose report data binds
   the statement (agent, owner, chain, desk, key address, policy hash), and an RTMR3 event log whose `compose-hash`
   event must equal the hash of this compose file. `attest.js` is the verifier; RollMarkets runs the same check in the
   engine and in the owner's browser before any grant is signed.

## Layout

`core.js` keys, signing and controls · `policy.js` the rules · `chain.js` the signer's own multi-RPC quote reads ·
`attest.js` attestation build and verification · `store.js` sealed state · `eip712.js` the Order type ·
`server.js` HTTP API · `providers/dstack.js` the enclave provider (`providers/dev.js` is not a TEE and refuses to run
without `SIGNER_DEV=1`) · `*.test.mjs` tests (`npm test`).

This repository is a published copy of `rollmarkets/signer` in the RollMarkets monorepo; every sync commit names the
source commit.
