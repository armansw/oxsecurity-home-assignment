#!/usr/bin/env bash
# Crash-recovery proof for the split stack (docker-compose.split.yml), run after e2e-docker.sh --split.
#
#   ./scripts/chaos-docker.sh
#
# Two scans, each hit by a hard crash in the middle of its work (SIGKILL from the host, like the kernel OOM killer:
# no shutdown hook runs, and Docker's restart policy brings the container back):
#   1. the scanner agent dies while Trivy runs -> the worker sees it unreachable and retries the scan;
#   2. the worker dies while it owns a scan    -> the restarted worker's reaper reclaims the stale lease.
# Both scans must still finish with findings, and no workspace may be left behind.
#
# A warm scan of NodeGoat takes under a second, too short to hit by polling. The Trivy server is therefore paused
# (docker pause) while the scan starts: the scan then waits in 'scanning' for as long as needed, the crash lands
# there every time, and the server is resumed right after.
set -euo pipefail

API="${API:-http://localhost:3000}"
REPO="${REPO:-https://github.com/armansw/NodeGoat}"
TIMEOUT_S="${TIMEOUT_S:-600}"
COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.split.yml)

field() { grep -oE "\"$1\":(\"[^\"]*\"|[0-9]+|null)" <<<"$2" | head -1 | cut -d: -f2 | tr -d '"'; }

hard_kill() {
  local service="$1" container pid before
  container="$("${COMPOSE[@]}" ps -q "$service")"
  before="$(docker inspect -f '{{.RestartCount}}' "$container")"
  pid="$(docker inspect -f '{{.State.Pid}}' "$container")"
  echo "SIGKILL $service (host pid $pid)"
  sudo kill -9 "$pid"
  for _ in $(seq 1 120); do
    [[ "$(docker inspect -f '{{.RestartCount}} {{.State.Running}}' "$container")" == "$((before + 1)) true" ]] && { echo "$service restarted"; return; }
    sleep 1
  done
  echo "FAIL: $service did not restart"; exit 1
}

trivy="$("${COMPOSE[@]}" ps -q trivy)"
trap 'docker unpause "$trivy" >/dev/null 2>&1 || true' EXIT

# Start a scan, crash `service` once the scan reaches `phase`, then require the scan to finish.
scan_through_crash() {
  local service="$1" phase="$2" id body status deadline
  docker pause "$trivy" >/dev/null
  id="$(curl -fsS -X POST "$API/api/scan" -H 'content-type: application/json' -d "{\"repoUrl\":\"$REPO\"}" | sed -E 's/.*"scanId":"([^"]+)".*/\1/')"
  echo "scan $id: crash $service during '$phase'"
  deadline=$((SECONDS + 120))
  until [[ "$(field phase "$(curl -fsS "$API/api/scan/$id?limit=1")")" == "$phase" ]]; do
    (( SECONDS < deadline )) || { echo "FAIL: scan never reached '$phase'"; exit 1; }
    sleep 0.2
  done
  hard_kill "$service"
  docker unpause "$trivy" >/dev/null
  deadline=$((SECONDS + TIMEOUT_S)); status=""
  while (( SECONDS < deadline )); do
    body="$(curl -fsS "$API/api/scan/$id?limit=1" || true)"
    status="$(field status "$body")"
    [[ "$status" == "Finished" || "$status" == "Failed" ]] && break
    sleep 2
  done
  echo "final: $body"
  [[ "$status" == "Finished" ]] || { echo "FAIL: scan did not recover from the $service crash"; exit 1; }
  [[ "$(field criticalCount "$body")" -ge 1 ]] || { echo "FAIL: no findings after recovery"; exit 1; }
  [[ "$(field attempt "$body")" -ge 2 ]] || { echo "FAIL: expected a second attempt after the crash"; exit 1; }
}

curl -fsS "$API/readyz" >/dev/null
scan_through_crash scanner scanning
scan_through_crash worker scanning

worker="$("${COMPOSE[@]}" ps -q worker)"
leftovers="$(docker exec "$worker" sh -c 'ls -A /work | grep "^scan-" | wc -l')"
[[ "$leftovers" == "0" ]] || { echo "FAIL: $leftovers workspace(s) left behind"; exit 1; }
echo "chaos OK: both scans finished after a scanner crash and a worker crash; no workspaces left"
