# Compliant example: zero medium+ findings expected from iac-guard.
FROM node:20.11.1-bookworm-slim@sha256:0b8f148ee68b740485681f0e829a9c2e60c60a1c2bf46116e640273973596340

ENV NODE_ENV=production

RUN apt-get update \
 && apt-get install -y --no-install-recommends curl=7.88.1-10+deb12u14 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY package.json ./
RUN npm ci --omit=dev
COPY dist/ ./dist/

RUN useradd -r -u 10001 appuser
USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

CMD ["node", "dist/server.js"]
