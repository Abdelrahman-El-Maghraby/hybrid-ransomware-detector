#!/bin/sh
# Start Caddy (the proxy image's entrypoint) with a request-body cap just above
# the API's own upload limit, so the API answers an oversized upload with its
# JSON 413 and counts it. AEGIS_API_MAX_UPLOAD_MB is read like the API reads it:
# empty or unset means 50; it must be a number above 0 (MiB). The cap is the
# whole MiB plus one, which covers a fraction and the 64 KiB of form overhead.
set -eu
mb="${AEGIS_API_MAX_UPLOAD_MB:-50}"
case "$mb" in
  *[!0-9.]* | *.*.* | . )
    echo "aegis-proxy: AEGIS_API_MAX_UPLOAD_MB='$mb' must be a number above 0 (MiB)" >&2
    exit 64 ;;
esac
whole="${mb%%.*}"
whole="${whole:-0}"
case "$mb" in
  *[1-9]*) ;;
  *) echo "aegis-proxy: AEGIS_API_MAX_UPLOAD_MB='$mb' must be a number above 0 (MiB)" >&2
     exit 64 ;;
esac
while :; do                              # drop leading zeros (sh reads 08 as octal)
  case "$whole" in 0?*) whole="${whole#0}" ;; *) break ;; esac
done
AEGIS_PROXY_MAX_BODY_MIB=$((whole + 1))
export AEGIS_PROXY_MAX_BODY_MIB
exec caddy run --config /etc/caddy/Caddyfile --adapter caddyfile "$@"
