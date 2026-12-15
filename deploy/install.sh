#!/usr/bin/env bash
# One command to install the server deployment (docker compose) on a host with
# Docker Engine and Compose v2. Run it from a checkout or an unpacked release.
#
#   deploy/install.sh                                   # self-signed certificate for this host
#   deploy/install.sh --hostname aegis.corp.example --cert server.crt --key server.key
#   deploy/install.sh --port 9443 --no-start            # prepare only, start later
#   deploy/install.sh --uninstall                       # stop and remove the containers
#   deploy/install.sh --uninstall --purge               # also delete volumes, secrets and certificate
#
# What it does, each step skipped when already done (safe to run again):
#   1. secrets in deploy/secrets: a new API token and intel token; the external
#      services (VirusTotal, LLM, sandbox, e-mail) stay off with empty files.
#      Existing files are never overwritten.
#   2. TLS in deploy/tls: copies --cert/--key, or keeps an existing pair, or
#      makes a self-signed certificate for --hostname (for evaluation; replace
#      it with your own for production, docs/DEPLOYMENT.md).
#   3. settings in deploy/install.env (port, folders), passed to compose with
#      --env-file. No .env is written in the checkout.
#   4. docker compose up --build --wait, then GET /ready through TLS.
# The API token is never printed: it is in deploy/secrets/api_token.
set -euo pipefail
cd "$(dirname "$0")/.."

hostname_=""
port=""
cert=""
key=""
start=1
uninstall=0
purge=0
yes=0

usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; }
die() { echo "install.sh: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --hostname) hostname_="${2:?--hostname needs a value}"; shift 2 ;;
    --port) port="${2:?--port needs a value}"; shift 2 ;;
    --cert) cert="${2:?--cert needs a file}"; shift 2 ;;
    --key) key="${2:?--key needs a file}"; shift 2 ;;
    --no-start) start=0; shift ;;
    --uninstall) uninstall=1; shift ;;
    --purge) purge=1; shift ;;
    --yes|-y) yes=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

env_file="${AEGIS_INSTALL_ENV:-deploy/install.env}"
# Earlier settings come first; options given now replace them.
if [ -f "$env_file" ]; then
  # shellcheck disable=SC1090
  set -a; . "$env_file"; set +a
fi
secrets_dir="${AEGIS_SECRETS_DIR:-./deploy/secrets}"
tls_dir="${AEGIS_TLS_DIR:-./deploy/tls}"
port="${port:-${AEGIS_HTTPS_PORT:-8443}}"
hostname_="${hostname_:-${AEGIS_HOSTNAME:-$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo localhost)}}"
case "$port" in ''|*[!0-9]*) die "--port must be a number" ;; esac
case "$hostname_" in *[!A-Za-z0-9.:-]*|'') die "--hostname has characters a certificate name cannot hold" ;; esac

compose() { docker compose --env-file "$env_file" "$@"; }

need_docker() {
  command -v docker >/dev/null 2>&1 || die "docker not found: install Docker Engine (https://docs.docker.com/engine/install/)"
  docker compose version >/dev/null 2>&1 || die "docker compose v2 not found (the 'docker compose' plugin)"
}

if [ "$uninstall" = 1 ]; then
  need_docker
  [ -f "$env_file" ] || { env_file="$(mktemp)"; trap 'rm -f -- "$env_file"' EXIT; }
  if [ "$purge" = 1 ]; then
    if [ "$yes" != 1 ]; then
      printf 'Delete the volumes (quarantine, reports, rule packs), %s and %s? [y/N] ' "$secrets_dir" "$tls_dir"
      read -r answer
      case "$answer" in y|Y|yes|YES) ;; *) echo "Nothing deleted."; exit 1 ;; esac
    fi
    compose down -v --remove-orphans
    rm -rf -- "$secrets_dir" "$tls_dir"
    rm -f -- "${AEGIS_INSTALL_ENV:-deploy/install.env}"
    echo "Removed the containers, volumes, secrets and certificate."
  else
    compose down --remove-orphans
    echo "Stopped and removed the containers. Volumes, secrets and certificate are kept."
  fi
  exit 0
fi
[ "$purge" = 1 ] && die "--purge goes with --uninstall"

token() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets; print(secrets.token_urlsafe(40))'
  else
    openssl rand -base64 40 | tr '+/' '-_' | tr -d '=\n'; echo
  fi
}

# 1. secrets
umask 077
mkdir -p "$secrets_dir"
chmod 0700 "$secrets_dir"
made=""
for name in api_token intel_token; do
  if [ ! -s "$secrets_dir/$name" ]; then token > "$secrets_dir/$name"; made="$made $name"; fi
done
for name in virustotal_api_key openai_api_key sandbox_token smtp_password; do
  [ -e "$secrets_dir/$name" ] || { : > "$secrets_dir/$name"; made="$made $name"; }
done
chmod 0644 "$secrets_dir"/*          # read by uid 10001 / 10002 in the containers; the 0700 folder keeps other host users out
echo "Secrets: $secrets_dir (${made:+new:$made}${made:-all kept})"

# 2. TLS
mkdir -p "$tls_dir"
chmod 0755 "$tls_dir"                # mounted as a folder: uid 10003 (the proxy) must open it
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
    -addext "subjectAltName=$san" \
    -keyout "$tls_dir/key.pem" -out "$tls_dir/cert.pem" 2>/dev/null
  echo "TLS: self-signed certificate for $hostname_ in $tls_dir (evaluation only; use your own for production)"
fi
chmod 0644 "$tls_dir"/*.pem

# 3. settings
cat > "$env_file" <<EOF
# Written by deploy/install.sh; read with: docker compose --env-file $env_file ...
AEGIS_HTTPS_PORT=$port
AEGIS_HOSTNAME=$hostname_
AEGIS_SECRETS_DIR=$secrets_dir
AEGIS_TLS_DIR=$tls_dir
EOF
chmod 0600 "$env_file"
umask 022

if [ "$start" = 0 ]; then
  echo "Prepared. Start with: docker compose --env-file $env_file up -d --build --wait"
  exit 0
fi

# 4. start and check
need_docker
compose up -d --build --wait
code=""
if command -v curl >/dev/null 2>&1; then
  curl_err="$(mktemp)"; trap 'rm -f -- "$curl_err"' EXIT
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    code="$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$tls_dir/cert.pem" \
      --resolve "$hostname_:$port:127.0.0.1" \
      -H "Authorization: Bearer $(cat "$secrets_dir/api_token")" \
      "https://$hostname_:$port/ready" 2>"$curl_err" || true)"
    [ "$code" = 200 ] && break
    sleep 3
  done
  [ "$code" = 200 ] || { cat -- "$curl_err" >&2; die "the services started but GET /ready answered '${code:-nothing}' (see: docker compose --env-file $env_file logs)"; }
fi
cat <<EOF

Aegis Sentinel is running: https://$hostname_:$port${code:+ (GET /ready -> $code)}
  API token:  $secrets_dir/api_token  (send as "Authorization: Bearer <token>")
  Scan:       curl --cacert $tls_dir/cert.pem -H "Authorization: Bearer \$(cat $secrets_dir/api_token)" \\
                -F file=@<file> https://$hostname_:$port/scan
  Manage:     docker compose --env-file $env_file ps | logs | down
  Remove:     deploy/install.sh --uninstall [--purge]
EOF
