# syntax=docker/dockerfile:1
ARG NODE_VERSION=22

FROM node:${NODE_VERSION}-alpine AS build
ARG PNPM_VERSION=10.18.0
RUN corepack enable && corepack prepare "pnpm@${PNPM_VERSION}" --activate
WORKDIR /app
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml* ./
RUN pnpm install --frozen-lockfile
COPY tsconfig.json ./
COPY *.ts ./
# Declarations are not needed at runtime (and fail to emit under pnpm's layout).
RUN pnpm exec tsc --outDir dist --declaration false
RUN pnpm prune --prod --ignore-scripts

FROM node:${NODE_VERSION}-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY --from=build --chown=node:node /app/node_modules ./node_modules
COPY --from=build --chown=node:node /app/dist ./dist
COPY --chown=node:node public ./public
COPY --chown=node:node fido-conformance-mds ./fido-conformance-mds
COPY --chown=node:node package.json ./
USER node
EXPOSE 8000
CMD ["node", "dist/index.js"]
