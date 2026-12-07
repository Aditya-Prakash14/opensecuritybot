# syntax=docker/dockerfile:1
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

FROM node:22-alpine
LABEL org.opencontainers.image.title="opensecuritybot" \
      org.opencontainers.image.description="VAPT-Agent — local CLI that triages, explains and reports scanner findings" \
      org.opencontainers.image.source="https://github.com/Aditya-Prakash14/opensecuritybot" \
      org.opencontainers.image.url="https://opensecuritybot.vercel.app" \
      org.opencontainers.image.licenses="MIT"

ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --from=build /app/dist ./dist
COPY skills ./skills
COPY LICENSE ./

RUN mkdir /work && chown node:node /work
WORKDIR /work
USER node

ENTRYPOINT ["node", "/app/dist/cli.js"]
