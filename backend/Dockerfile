# syntax=docker/dockerfile:1

# Declared BEFORE the first FROM on purpose: an ARG default does not cross build stages, so a
# per-stage default would have to be repeated and could drift. Global scope means both the
# builder (which clones this ref) and the runtime (which stamps it into SCANNER_BUILD_REF for
# /health) read the same value, with or without a --build-arg. Keep in sync with
# deploy/docker-compose.yml's SCANNER_REF fallback and deploy/.env.example.
ARG SCANNER_REF=v0.45.0

# --- Stage 1: build the CGO-enabled Go scanner binary -------------------------
# CGO is MANDATORY: a CGO_ENABLED=0 build registers zero tree-sitter parsers and
# silently detects nothing (SAST becomes a no-op). The build-time smoke check
# below fails the image build if that ever regresses.
FROM golang:1.26-bookworm AS scanner-builder

ARG SCANNER_REPO=https://github.com/Mohamedashmar432/zero-strike-SAST-engine.git
ARG SCANNER_REF
ENV CGO_ENABLED=1

WORKDIR /src
# ponytail: no BuildKit secret mount here — Railway's builder rejects any
# `--mount=type=secret` outright (build fails even when unused), and SCANNER_REPO
# is public by default so no auth is needed. Private repo on a builder that
# supports BuildKit secrets? Add the mount back locally; on Railway, build the
# image via CI where secrets work and push to GHCR instead (docs/DEPLOYMENT_OPTIONS.md).
RUN git clone --depth 1 --branch "${SCANNER_REF}" "${SCANNER_REPO}" .
RUN go build -o /out/zerostrike ./cmd/zerostrike

# Smoke check: a real CGO build must find the vulnerable pattern below. A
# parserless build finds nothing and this RUN fails, blocking a broken image.
# ponytail: fires ZS-PY-005 (os.system() command injection) — a single-expression
# rule, not a cross-line taint flow, so it's less likely to silently stop matching
# across scanner versions than the previous SQL-injection fixture (confirmed via
# local docker build against v0.23.1: that fixture no longer matches any rule,
# while CGO/tree-sitter parsing itself is fine — Diagnostics comes back clean).
# If this rule ID also stops matching a future scanner version, update the sample
# rather than dropping the gate.
RUN mkdir -p /smoke && printf '%s\n' \
      'import os' \
      'from flask import request' \
      'def handler():' \
      "    cmd = request.args.get('cmd')" \
      '    os.system(cmd)' \
      > /smoke/vuln.py \
    ; /out/zerostrike scan /smoke --format json > /smoke/out.json 2>/smoke/err.log ; \
    grep -q '"RuleID"' /smoke/out.json \
      && echo "scanner smoke check passed (findings present -> CGO parsers active)" \
      || { echo "=== smoke check FAILED — /out/zerostrike stdout ==="; cat /smoke/out.json; \
           echo "=== stderr ==="; cat /smoke/err.log; exit 1; }

# --- Stage 2: the FastAPI backend --------------------------------------------
FROM python:3.12-slim

# git is needed for server-side cloud-scan cloning; ca-certificates for TLS clone/OSV.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=scanner-builder /out/zerostrike /usr/local/bin/zerostrike
# The scanner's built-in rule YAML (data only), so the Scan Engine page can list every rule, not just
# those that have fired. Same ref as the binary: it comes from the checkout in the builder stage.
COPY --from=scanner-builder /src/internal/rules/data /usr/local/share/zerostrike/rules
ENV SCANNER_RULES_DIR=/usr/local/share/zerostrike/rules

# Stamp which engine went in, so /health can report it. The binary cannot say: the build above
# sets no version ldflag, so `zerostrike --version` prints "dev" regardless of the ref. Without
# this, "is prod running the scanner I think it is" needs a shell in the container -- which is
# how a v0.24.0 engine, missing every large-repo fix, ran in production unnoticed.
ARG SCANNER_REF
ENV SCANNER_BUILD_REF=${SCANNER_REF}

# The portal's own release version, baked by the release pipeline from the git tag (--build-arg
# PORTAL_VERSION=1.4.0). A major or minor change makes an admin broadcast DRAFT at startup (never a send).
# Unset stays "0.0.0-dev": no draft until it is set.
ARG PORTAL_VERSION=0.0.0-dev
ENV PORTAL_VERSION=${PORTAL_VERSION}

WORKDIR /app
# ponytail: one COPY, not two — Railway's remote build cache has been observed
# returning "failed to calculate checksum of ref ...: not found" on a stale/evicted
# COPY layer here; a single instruction avoids depending on that intermediate ref.
COPY . .
RUN pip install --no-cache-dir -e .

# Non-root runtime. Ephemeral clone dir owned by the app user (reports persist in Mongo).
RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /tmp/zs-clones \
    && chown -R appuser:appuser /app /tmp/zs-clones
USER appuser

EXPOSE 8000
# ponytail: shell form, not exec form — Railway assigns its own $PORT and routes
# external traffic there; a hardcoded --port 8000 leaves the app unreachable even
# though it starts up healthy. ${PORT:-8000} keeps 8000 as the default for
# docker-compose/local runs that never set $PORT.
#
# Client IP for rate limiting/audit: uvicorn's --proxy-headers with --forwarded-allow-ips='*'
# takes the LEFTMOST X-Forwarded-For entry, which is client-supplied and therefore spoofable
# (rotating it yields a fresh rate-limit bucket per request). So uvicorn is NOT told to trust
# proxy headers; app.core.rate_limit.client_ip instead reads the entry TRUSTED_PROXY_HOPS from
# the RIGHT of X-Forwarded-For -- the address our own outermost proxy appended. 1 = one proxy in
# front (Azure Container Apps ingress, or Caddy in deploy/). Set it to the real proxy count for
# other setups, e.g. 2 with Front Door or Application Gateway in front of ACA.
ENV TRUSTED_PROXY_HOPS=1
CMD ["sh", "-c", "uvicorn app.main:app --no-server-header --host 0.0.0.0 --port ${PORT:-8000}"]
