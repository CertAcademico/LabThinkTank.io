#!/usr/bin/env bash
# estatus.sh — pone en alta el sitio público de CTI-Lab con un solo comando.
#
#   ./scripts/estatus.sh          revisa; solo repara si el sitio público falla
#   ./scripts/estatus.sh --force  rota el túnel y redespliega aunque funcione
#
# Pasos (solo los necesarios):
#   1. Arranca Docker Desktop si está apagado (los contenedores vuelven solos).
#   2. Si https://frontend-woad-one-20.vercel.app/api/... da 200, termina.
#   3. Si el túnel actual responde pero Vercel apunta a otra URL, solo redespliega.
#   4. Si no, recrea SOLO el contenedor cloudflared-quick (sin tocar backend,
#      frontend ni labs), toma la URL nueva y la verifica.
#   5. Actualiza frontend/vercel.json, commit + push (solo ese archivo),
#      `vercel --prod --yes` y verifica el sitio público.
#
# Pensado también para cron/launchd: sin interacción, log en logs/estatus.log,
# y un lock para que dos ejecuciones no choquen.

set -uo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SITE="https://frontend-woad-one-20.vercel.app"
PROBE="/api/auth/signup-policy"
CONTAINER="cti-lab-cloudflared-quick-1"
VJSON="$ROOT/frontend/vercel.json"
LOG_DIR="$ROOT/logs"
LOCK="/tmp/cti-lab-estatus.lock"
FORCE=0
[[ "${1:-}" == "--force" ]] && FORCE=1

mkdir -p "$LOG_DIR"
exec > >(tee -a "$LOG_DIR/estatus.log") 2>&1

log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"; }
die() { log "ERROR: $*"; exit 1; }

if ! mkdir "$LOCK" 2>/dev/null; then
  log "Otra ejecución en curso ($LOCK); salgo."; exit 0
fi
trap 'rmdir "$LOCK" 2>/dev/null' EXIT

# Código HTTP de una URL. Resuelve el host con 1.1.1.1 para evitar la caché DNS
# local, que a veces da 000 con URLs trycloudflare recién creadas.
http_code() {
  local url="$1" host ip
  host="$(echo "$url" | sed -E 's#https?://([^/]+).*#\1#')"
  ip="$(dig +short "$host" @1.1.1.1 2>/dev/null | grep -E '^[0-9.]+$' | head -1)"
  if [[ -n "$ip" ]]; then
    curl -s -o /dev/null -w '%{http_code}' -m 15 --resolve "$host:443:$ip" "$url"
  else
    curl -s -o /dev/null -w '%{http_code}' -m 15 "$url"
  fi
}

# Reintenta hasta obtener 200 (intentos, pausa).
wait_200() {
  local url="$1" tries="${2:-10}" pause="${3:-6}" c
  for ((i = 1; i <= tries; i++)); do
    c="$(http_code "$url")"
    [[ "$c" == 200 ]] && return 0
    log "  $url -> $c (intento $i/$tries)"
    sleep "$pause"
  done
  return 1
}

current_url() { grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' "$VJSON" | head -1; }

# ---------------------------------------------------------------- 1. Docker
if ! docker info >/dev/null 2>&1; then
  log "Docker apagado: arrancando Docker Desktop…"
  open -a Docker
  for ((i = 0; i < 60; i++)); do docker info >/dev/null 2>&1 && break; sleep 5; done
  docker info >/dev/null 2>&1 || die "Docker no arrancó en 5 min"
  log "Docker listo; esperando a los contenedores…"
  sleep 20
fi
log "Contenedores en marcha: $(docker ps -q | wc -l | tr -d ' ')"

# ---------------------------------------------------------------- 2. ¿Ya funciona?
if [[ $FORCE -eq 0 ]] && wait_200 "$SITE$PROBE" 3 5; then
  log "OK: el sitio público responde 200 ($(current_url)). Nada que hacer."
  exit 0
fi

# ---------------------------------------------------------------- 3/4. Túnel
OLD_URL="$(current_url)"
NEW_URL=""

running_url() {
  docker logs "$CONTAINER" 2>&1 | grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' \
    | grep -v '^https://www\.' | tail -1
}

if [[ $FORCE -eq 0 ]] && docker ps --format '{{.Names}}' | grep -qx "$CONTAINER"; then
  U="$(running_url)"
  if [[ -n "$U" ]] && wait_200 "$U$PROBE" 2 3; then
    log "El túnel actual responde ($U); no se recrea."
    NEW_URL="$U"
  fi
fi

if [[ -z "$NEW_URL" ]]; then
  # Recrear (no restart): tras un 429 de trycloudflare, un contenedor reiniciado
  # se queda colgado después del precheck; uno recién creado no.
  for attempt in 1 2 3; do
    log "Recreando túnel (intento $attempt/3)…"
    (cd "$ROOT" && docker compose --profile quick up -d --force-recreate --no-deps cloudflared-quick) \
      || die "docker compose falló"
    for ((i = 0; i < 30; i++)); do
      NEW_URL="$(running_url)"
      [[ -n "$NEW_URL" ]] && break
      sleep 3
    done
    [[ -n "$NEW_URL" ]] && break
    log "Sin URL en 90 s (posible 429 de trycloudflare). Espero 5 min antes de reintentar."
    sleep 300
  done
  [[ -n "$NEW_URL" ]] || die "el túnel no obtuvo URL tras 3 intentos"
  log "URL nueva: $NEW_URL"
  wait_200 "$NEW_URL$PROBE" 10 6 || die "el túnel no responde 200 ($NEW_URL)"
fi

# ---------------------------------------------------------------- 5. Vercel
if [[ "$NEW_URL" != "$OLD_URL" ]]; then
  log "Actualizando vercel.json: $OLD_URL -> $NEW_URL"
  sed -i '' "s#$OLD_URL#$NEW_URL#" "$VJSON"
  cd "$ROOT"
  git add frontend/vercel.json
  git commit -q -m "chore: point Vercel /api rewrite to new Cloudflare tunnel" -- frontend/vercel.json \
    && git push -q origin main \
    || log "AVISO: commit/push falló; el despliegue sigue igualmente."
fi

log "Desplegando en Vercel…"
(cd "$ROOT/frontend" && vercel --prod --yes >/dev/null 2>&1) || die "vercel --prod falló"

if wait_200 "$SITE$PROBE" 10 6; then
  log "OK: sitio público en alta ($SITE) vía $NEW_URL"
else
  die "el sitio público no responde 200 tras desplegar"
fi
