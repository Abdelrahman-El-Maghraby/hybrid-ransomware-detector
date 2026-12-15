#!/usr/bin/env bash
# One command to install the central console (docs/CONSOLE.md) with Docker
# Compose v2, from a checkout or an unpacked release.
#
#   deploy/install-console.sh                          # self-signed certificate for this host
#   deploy/install-console.sh --hostname console.corp.example --cert c.crt --key c.key
#   deploy/install-console.sh --client-ca agents-ca.crt   # mutual TLS: agents need a certificate
#   deploy/install-console.sh --add-agent laptop-01    # after install: prints CONSOLE_TOKEN once
#   deploy/install-console.sh --rulepack-key BASE64KEY # trust a rule-pack publisher's public key
#   deploy/install-console.sh --publish-rulepack p.tar.gz  # p.tar.gz.sig beside it; agents fetch it
#   deploy/install-console.sh --uninstall [--purge]    # --purge also deletes the database, token, certificate
#
# Steps, each skipped when already done (safe to run again):
#   1. admin token in deploy/console-secrets/admin_token (never overwritten)
#   2. TLS in deploy/console-tls: --cert/--key copied, an existing pair kept,
#      or a self-signed certificate for --hostname (evaluation only)
#   3. settings in deploy/console.env (no .env is written in the checkout)
#   4. docker compose -f docker-compose.console.yml up --build --wait, then
#      GET /health through TLS
# The admin token is never printed: it is in deploy/console-secrets/admin_token.
set -euo pipefail
cd "$(dirname "$0")/.."

hostname_=""
port=""
cert=""
key=""
client_ca=""
agent=""
rulepack_key=""
publish=""
start=1
uninstall=0
purge=0
yes=0

usage() { sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; }
die() { echo "install-console.sh: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --hostname) hostname_="${2:?--hostname needs a value}"; shift 2 ;;
    --port) port="${2:?--port needs a value}"; shift 2 ;;
    --cert) cert="${2:?--cert needs a file}"; shift 2 ;;
    --key) key="${2:?--key needs a file}"; shift 2 ;;
    --client-ca) client_ca="${2:?--client-ca needs a file}"; shift 2 ;;
    --add-agent) agent="${2:?--add-agent needs a name}"; shift 2 ;;
    --rulepack-key) rulepack_key="${2:?--rulepack-key needs a base64 public key}"; shift 2 ;;
    --publish-rulepack) publish="${2:?--publish-rulepack needs a pack file}"; shift 2 ;;
    --no-start) start=0; shift ;;
    --uninstall) uninstall=1; shift ;;
    --purge) purge=1; shift ;;
    --yes|-y) yes=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

env_file="${AEGIS_CONSOLE_INSTALL_ENV:-deploy/console.env}"
if [ -f "$env_file" ]; then
  # shellcheck disable=SC1090
  set -a; . "$env_file"; set +a
fi
secrets_dir="${AEGIS_CONSOLE_SECRETS_DIR:-./deploy/console-secrets}"
tls_dir="${AEGIS_CONSOLE_TLS_DIR:-./deploy/console-tls}"
port="${port:-${AEGIS_CONSOLE_PORT:-8766}}"
hostname_="${hostname_:-${AEGIS_CONSOLE_HOSTNAME:-$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo localhost)}}"
case "$port" in ''|*[!0-9]*) die "--port must be a number" ;; esac
case "$hostname_" in *[!A-Za-z0-9.:-]*|'') die "--hostname has characters a certificate name cannot hold" ;; esac
case "$agent" in *[!A-Za-z0-9._-]*) die "--add-agent: use letters, digits, '.', '_' or '-'" ;; esac
[ "$purge" = 1 ] && [ "$uninstall" = 0 ] && die "--purge goes with --uninstall"
case "$rulepack_key" in *[!A-Za-z0-9+/=,]*) die "--rulepack-key: base64 public keys, comma-separated (tools/rulepack.py keygen prints one)" ;; esac
rulepack_keys="${rulepack_key:-${AEGIS_CONSOLE_RULEPACK_PUBLIC_KEYS:-}}"

compose() { docker compose -f docker-compose.console.yml --env-file "$env_file" "$@"; }
need_docker() {
  command -v docker >/dev/null 2>&1 || die "docker not found: install Docker Engine (https://docs.docker.com/engine/install/)"
  docker compose version >/dev/null 2>&1 || die "docker compose v2 not found (the 'docker compose' plugin)"
}

add_agent() {
  # The token is printed once, by the console itself, for that machine's .env.
  compose exec -T console python -m api.console add-agent "$1"
}

if [ "$uninstall" = 1 ]; then
  need_docker
  [ -f "$env_file" ] || { env_file="$(mktemp)"; trap 'rm -f -- "$env_file"' EXIT; }
  if [ "$purge" = 1 ]; then
    if [ "$yes" != 1 ]; then
      printf 'Delete the console database (agents, alerts), %s and %s? [y/N] ' "$secrets_dir" "$tls_dir"
      read -r answer
      case "$answer" in y|Y|yes|YES) ;; *) echo "Nothing deleted."; exit 1 ;; esac
    fi
    compose down -v --remove-orphans
    rm -rf -- "$secrets_dir" "$tls_dir"
    rm -f -- "${AEGIS_CONSOLE_INSTALL_ENV:-deploy/console.env}"
    echo "Removed the console, its database, token and certificate."
  else
    compose down --remove-orphans
    echo "Stopped and removed the console container. Database, token and certificate are kept."
  fi
  exit 0
fi

if [ -n "$publish" ]; then
  # Publishing needs a running console that trusts the publisher's key.
  [ -f "$publish" ] || die "--publish-rulepack: no such file $publish"
  [ -f "$publish.sig" ] || die "--publish-rulepack: the signature $publish.sig is missing (tools/rulepack.py sign)"
  [ -f "$env_file" ] || die "install the console first"
  need_docker
  compose ps --status running -q console 2>/dev/null | grep -q . || die "the console is not running (start it first)"
  compose exec -T console python -m api.console publish-rulepack - \
    --signature-b64 "$(tr -d '[:space:]' < "$publish.sig")" < "$publish"
  exit $?
fi

if [ -n "$agent" ] && [ -f "$env_file" ] && [ "$start" = 1 ] && [ -z "$cert$key$client_ca" ]; then
  need_docker
  if compose ps --status running -q console 2>/dev/null | grep -q .; then
    add_agent "$agent"
    exit 0
  fi
fi

# 1. admin token
umask 077
mkdir -p "$secrets_dir"
chmod 0700 "$secrets_dir"
if [ -s "$secrets_dir/admin_token" ]; then
  echo "Admin token: $secrets_dir/admin_token (kept)"
else
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$secrets_dir/admin_token"
  else
    openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' > "$secrets_dir/admin_token"; echo >> "$secrets_dir/admin_token"
  fi
  echo "Admin token: $secrets_dir/admin_token (new)"
fi
chmod 0644 "$secrets_dir/admin_token"     # read by uid 10004 in the container; the 0700 folder keeps other host users out

# 2. TLS
mkdir -p "$tls_dir"
chmod 0755 "$tls_dir"                # mounted as a folder: uid 10004 (the console) must open it
if [ -n "$cert$key" ]; then
  [ -f "$cert" ] && [ -f "$key" ] || die "--cert and --key must both name existing PEM files"
  cp -- "$cert" "$tls_dir/cert.pem"
  cp -- "$key" "$tls_dir/key.pem"
  echo "TLS: your certificate copied to $tls_dir"
elif [ -s "$tls_dir/cert.pem" ] && [ -s "$tls_dir/key.pem" ]; then
  echo "TLS: existing certificate in $tls_dir kept"
else
  command -v openssl >/dev/null 2>&1 || die "openssl not found (needed for the self-signed certificate; or pass --cert/--key)"
  case "$hostname_" in
    *[!0-9.]*) san="DNS:$hostname_,DNS:localhost,IP:127.0.0.1" ;;
    *) san="IP:$hostname_,DNS:localhost,IP:127.0.0.1" ;;
  esac
  openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj "/CN=$hostname_" \
    -addext "subjectAltName=$san" -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
    -addext "extendedKeyUsage=serverAuth" \
    -keyout "$tls_dir/key.pem" -out "$tls_dir/cert.pem" 2>/dev/null
  echo "TLS: self-signed certificate for $hostname_ in $tls_dir (evaluation only; use your own for production)"
fi
mtls="${AEGIS_CONSOLE_TLS_CLIENT_CA:-}"
if [ -n "$client_ca" ]; then
  [ -f "$client_ca" ] || die "--client-ca must name an existing PEM file"
  cp -- "$client_ca" "$tls_dir/client-ca.pem"
  mtls=/etc/aegis-console/tls/client-ca.pem
  echo "Mutual TLS: agents need a certificate signed by $client_ca"
fi
chmod 0644 "$tls_dir"/*.pem

# 3. settings
cat > "$env_file" <<EOF
# Written by deploy/install-console.sh; use: docker compose -f docker-compose.console.yml --env-file $env_file ...
AEGIS_CONSOLE_PORT=$port
AEGIS_CONSOLE_HOSTNAME=$hostname_
AEGIS_CONSOLE_SECRETS_DIR=$secrets_dir
AEGIS_CONSOLE_TLS_DIR=$tls_dir
AEGIS_CONSOLE_TLS_CLIENT_CA=$mtls
AEGIS_CONSOLE_RULEPACK_PUBLIC_KEYS=$rulepack_keys
EOF
chmod 0600 "$env_file"
umask 022
# The old file was sourced above with set -a, and docker compose prefers the
# shell's variables to --env-file: load the new values so the container gets
# them (an added --rulepack-key would otherwise start the console without it).
set -a; . "$env_file"; set +a

if [ "$start" = 0 ]; then
  echo "Prepared. Start with: docker compose -f docker-compose.console.yml --env-file $env_file up -d --build --wait"
  exit 0
fi

# 4. start and check
need_docker
compose up -d --build --wait
code=""
if [ -z "$mtls" ] && command -v curl >/dev/null 2>&1; then
  curl_err="$(mktemp)"; trap 'rm -f -- "$curl_err"' EXIT
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    code="$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$tls_dir/cert.pem" \
      --resolve "$hostname_:$port:127.0.0.1" "https://$hostname_:$port/health" 2>"$curl_err" || true)"
    [ "$code" = 200 ] && break
    sleep 2
  done
  [ "$code" = 200 ] || { cat -- "$curl_err" >&2; die "the console started but GET /health answered '${code:-nothing}' (see: docker compose -f docker-compose.console.yml --env-file $env_file logs)"; }
fi
if [ -n "$rulepack_keys" ]; then
  rulepack_note="publish with deploy/install-console.sh --publish-rulepack PACK"
else
  rulepack_note="off (add a publisher key with --rulepack-key)"
fi
cat <<EOF

The console is running: https://$hostname_:$port/${code:+ (GET /health -> $code)}
  Admin token: $secrets_dir/admin_token  (browser: the page asks for it; scripts: "Authorization: Bearer <token>")
  Add a machine: deploy/install-console.sh --add-agent <name>   (prints its CONSOLE_TOKEN once)
  On that machine's .env: CONSOLE_URL=https://$hostname_:$port and the CONSOLE_TOKEN line;
                          CONSOLE_CA_FILE=<copy of $tls_dir/cert.pem> while the certificate is self-signed
  Rule packs: $rulepack_note
  Manage: docker compose -f docker-compose.console.yml --env-file $env_file ps | logs | down
  Remove: deploy/install-console.sh --uninstall [--purge]
EOF
if [ -n "$agent" ]; then add_agent "$agent"; fi
