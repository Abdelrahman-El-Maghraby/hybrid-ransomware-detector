# syntax=docker/dockerfile:1
# Aegis Sentinel server image. One image, two services with different users:
#   analysis  python -m api.server   opens the files; no network (docker-compose.yml)
#   intel     python -m api.intel    the only service that reaches VirusTotal / LLM / sandbox
# plus the `proxy` target: Caddy for TLS in front of the analysis socket.
# Hardening notes: docs/DEPLOYMENT.md.
ARG PYTHON=python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ARG CADDY=caddy:2.10.2-alpine@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d

# ---------------------------------------------------------------- dependencies
FROM ${PYTHON} AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
# The server's layers at the versions and hashes in requirements-server.lock (no
# GUI, no ML training: without scikit-learn no pickled model is ever loaded). A
# download whose SHA-256 is not in the lock stops the build (PR-12).
# pip itself first (requirements-pip.lock): the one venv seeds is older and has
# fixed advisories.
RUN python -m venv /opt/aegis \
 && /opt/aegis/bin/pip install --no-cache-dir --require-hashes -r requirements-pip.lock \
 && /opt/aegis/bin/pip install --no-cache-dir --require-hashes -r requirements-server.lock

# ---------------------------------------------------------------- TLS proxy
FROM ${CADDY} AS proxy
# The binary carries cap_net_bind_service, which makes exec fail once every
# capability is dropped. It listens on 8443 and needs none.
RUN setcap -r /usr/bin/caddy
COPY deploy/Caddyfile /etc/caddy/Caddyfile
# Sets the request-body cap from AEGIS_API_MAX_UPLOAD_MB, then runs Caddy
COPY deploy/proxy-start.sh /usr/local/bin/aegis-proxy-start
ENTRYPOINT ["/bin/sh", "/usr/local/bin/aegis-proxy-start"]

# ---------------------------------------------------------------- the services
FROM ${PYTHON} AS server
# Debian security updates published after the base digest was built (the SBOM
# scan fails on any fixable advisory), then libzbar0: the QR layer; unar: RAR
# archives. The base image's own pip is removed: the services run from the venv
# and never install anything.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends libzbar0 unar \
 && rm -rf /var/lib/apt/lists/* \
 && /usr/local/bin/python -m pip uninstall -y -q pip
# analysis 10001, intel 10002 and the console 10004 (docker-compose.console.yml)
# have their own groups. 10010 may connect to the
# intel socket (analysis only), 10020 to the API socket (the proxy only).
RUN groupadd -g 10001 analysis && groupadd -g 10002 intel \
 && groupadd -g 10010 intel-clients && groupadd -g 10020 api-clients \
 && useradd -r -M -u 10001 -g analysis -G intel-clients -d /var/lib/aegis -s /usr/sbin/nologin analysis \
 && useradd -r -M -u 10002 -g intel -d /var/lib/aegis-intel -s /usr/sbin/nologin intel \
 && groupadd -g 10004 console \
 && useradd -r -M -u 10004 -g console -d /var/lib/aegis-console -s /usr/sbin/nologin console \
 && mkdir -p /var/lib/aegis/RansomwareScanner/data /var/lib/aegis-intel /var/lib/aegis-console \
             /run/aegis/intel /run/aegis/api \
 && chown -R analysis:analysis /var/lib/aegis \
 && chown intel:intel /var/lib/aegis-intel && chmod 0700 /var/lib/aegis-intel \
 && chown console:console /var/lib/aegis-console && chmod 0700 /var/lib/aegis-console \
 && chown intel:intel-clients /run/aegis/intel && chmod 0750 /run/aegis/intel \
 && chown analysis:api-clients /run/aegis/api && chmod 0750 /run/aegis/api
COPY --from=build /opt/aegis /opt/aegis
COPY . /app
RUN test ! -e /app/core/containment.py && test ! -e /app/core/response.py \
 && test ! -e /app/core/open_files.py \
 && test ! -e /app/core/runtime_guard.py && test ! -e /app/core/runtime_sources.py \
 && test ! -e /app/core/runtime_etw.py && test ! -e /app/core/shadow_copies.py \
 && test ! -e /app/core/remote_sessions.py \
 && test ! -e /app/core/runtime_macos.py \
 && test ! -e /app/core/runtime_es.py \
 && test ! -e /app/core/fileless.py \
 && /opt/aegis/bin/python -m compileall -q /app
ENV PATH=/opt/aegis/bin:$PATH \
    PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring \
    AEGIS_PROFILE=production \
    LLM_PROVIDER=none
WORKDIR /app
USER 10001:10001
CMD ["python", "-m", "api.server"]
