#!/usr/bin/env bash
# Restore a backup made by deploy/backup.sh and start the deployment.
#   deploy/restore.sh BACKUP_DIR         (run next to docker-compose.yml)
# Existing volumes of the project are REPLACED. Config files are restored only when
# they are missing here (an existing .env / secrets folder is kept).
set -euo pipefail
cd "$(dirname "$0")/.."
src="$(cd "${1:?usage: deploy/restore.sh BACKUP_DIR}" && pwd)"
project="${COMPOSE_PROJECT_NAME:-aegis}"
# the version docker compose uses: the environment, else AEGIS_VERSION in .env
# (AEGIS_VERSION=4.9.0, quoted or not, with an optional "# comment"; L-A4)
if [ -z "${AEGIS_VERSION:-}" ] && [ -f .env ]; then
  AEGIS_VERSION="$(sed -n -E "s/^AEGIS_VERSION=[\"']?([A-Za-z0-9._+-]+)[\"']?[[:space:]]*(#.*)?$/\1/p" .env | tail -n 1)"
  if [ -z "$AEGIS_VERSION" ] && grep -Eq '^[[:space:]]*(export[[:space:]]+)?AEGIS_VERSION[[:space:]]*=' .env; then
    echo "AEGIS_VERSION in .env is not in the form AEGIS_VERSION=4.9.0: write it so," \
         "or set AEGIS_VERSION in the environment" >&2
    exit 1
  fi
fi
image="aegis-sentinel:${AEGIS_VERSION:-4.9.0}"
# checked before anything is stopped or replaced
if ! docker image inspect "$image" >/dev/null 2>&1; then
  echo "image $image not found: load or build it, or set AEGIS_VERSION" >&2
  exit 1
fi
# CR-31: every archive is read through before anything is stopped or replaced, so a
# damaged backup changes nothing
for archive in "$src/config.tar.gz" "$src/volumes/content.tar.gz" \
               "$src/volumes/analysis-state.tar.gz" "$src/volumes/intel-state.tar.gz"; do
  [ -f "$archive" ] || continue
  if ! tar -tzf "$archive" >/dev/null; then
    echo "backup archive $archive is damaged or incomplete: nothing was changed" >&2
    exit 1
  fi
done

if [ -f "$src/config.tar.gz" ]; then
  unpacked="$(mktemp -d)"
  tar -xzf "$src/config.tar.gz" -C "$unpacked"
  # back to where this deployment keeps them; -n never overwrites what is here
  [ -f "$unpacked/.env" ] && [ ! -e .env ] && cp -p "$unpacked/.env" .env
  for part in secrets:"${AEGIS_SECRETS_DIR:-deploy/secrets}" tls:"${AEGIS_TLS_DIR:-deploy/tls}"; do
    name="${part%%:*}"; target="${part#*:}"
    [ -d "$unpacked/$name" ] || continue
    # copy only what is missing (cp -n exits non-zero on macOS when it skips a file)
    (cd "$unpacked/$name" && find . -type f) | while read -r f; do
      if [ ! -e "$target/$f" ]; then
        mkdir -p "$target/$(dirname "$f")"
        cp -p "$unpacked/$name/$f" "$target/$f"
      fi
    done
  done
  rm -rf "$unpacked"
  echo "config restored where missing"
fi
docker compose down --remove-orphans >/dev/null 2>&1 || true
docker compose up --no-start                       # creates the project's volumes
for vol in content analysis-state intel-state; do
  [ -f "$src/volumes/$vol.tar.gz" ] || continue
  name="$(docker volume ls -q --filter "label=com.docker.compose.project=$project" \
                              --filter "label=com.docker.compose.volume=$vol")"
  # unpacked beside the old content first; the old content goes only once that worked
  docker run --rm --network none --user 0 --entrypoint sh -v "$name:/v" -v "$src/volumes:/b:ro" \
    "$image" -c 'set -e; new=/v/.aegis-restore; rm -rf "$new"; mkdir "$new"
      if ! tar -xzf "/b/$1.tar.gz" --numeric-owner -C "$new"; then rm -rf "$new"; exit 1; fi
      find /v -mindepth 1 -maxdepth 1 ! -name .aegis-restore -exec rm -rf {} +
      find "$new" -mindepth 1 -maxdepth 1 -exec mv {} /v/ \;
      rmdir "$new"' sh "$vol"
  echo "volume $vol restored"
done
docker compose up -d --wait
echo "restored and running"
