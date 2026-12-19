# signer/Dockerfile — the agent signer image (build context: this folder only; see docs/AGENT-SIGNER.md).
#
# What runs in the enclave is pinned by the compose file's image DIGEST, which goes into the measured compose hash.
# For third parties to check that digest against this source, keep the build reproducible: pin the base image by
# digest (replace the tag below with node:22-slim@sha256:… at release), commit package-lock.json and use `npm ci`.
FROM node:22-slim@sha256:33e98153370617144233984251c9a2cb01784ecedc8dad02f5f79c68ad6c247c

ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json* ./
# reproducible: npm writes timestamped debug logs and a cache under /root/.npm — none of it may reach the image
ENV npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false npm_config_logs_max=0
RUN npm ci --omit=dev --ignore-scripts --loglevel=error && rm -rf /root/.npm /tmp/* /app/.npm
COPY eip712.js attest.js policy.js chain.js store.js core.js server.js ./
COPY providers ./providers

USER node
EXPOSE 8790
CMD ["node", "server.js"]
