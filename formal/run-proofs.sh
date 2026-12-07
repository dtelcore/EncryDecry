#!/usr/bin/env bash
# Prove the netcon v4 lemmas one at a time, unattended.
#
#   nohup bash formal/run-proofs.sh > formal/out/nohup.txt 2>&1 &
#
# One tamarin-prover runs at a time. Each lemma gets its own process, a time
# limit, a heap cap (HEAP, default 3g), and a watchdog that kills it if tamarin
# plus maude pass MEM_LIMIT_MB. Results go to formal/out/summary.txt as each
# lemma ends. On a 12 GB Linux machine: HEAP=8g MEM_LIMIT_MB=10000.

set -u
cd "$(dirname "$0")/.."

LEMMAS=(executable secrecy_listener secrecy_connector agreement_listener agreement_connector
        robust_psk robust_x25519 robust_mlkem robust_hqc robust_mceliece_connector)
TIME_LIMIT_S=${TIME_LIMIT_S:-10800}
MEM_LIMIT_MB=${MEM_LIMIT_MB:-4500}
HEAP=${HEAP:-3g}
OUT=${OUT:-formal/out}
SUMMARY=$OUT/summary.txt

if pgrep -x tamarin-prover >/dev/null || pgrep -f "bin/maude" >/dev/null; then
  echo "tamarin-prover or maude is already running; not starting a second one." >&2
  exit 1
fi

mkdir -p "$OUT"
echo "started $(date '+%F %T')  limit ${TIME_LIMIT_S}s and ${MEM_LIMIT_MB} MB per lemma" >> "$SUMMARY"

stop_all() { pkill -x tamarin-prover; pkill -f "bin/maude"; }
trap 'stop_all 2>/dev/null' EXIT
trap 'echo "stopped $(date "+%F %T")" >> "$SUMMARY"; exit 130' INT TERM

if command -v caffeinate >/dev/null; then caffeinate -i -w $$ & fi

for lemma in "${LEMMAS[@]}"; do
  log=$OUT/$lemma.txt
  if grep -qE "^ +$lemma \((all-traces|exists-trace)\): (verified|falsified)" "$log" 2>/dev/null; then
    echo "$lemma: already finished, skipped" >> "$SUMMARY"
    continue
  fi
  start=$(date +%s)
  peak=0
  note=""
  tamarin-prover "--prove=$lemma" formal/netcon-v4.spthy +RTS "-M$HEAP" -N2 -RTS > "$log" 2>&1 &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    mb=$(ps -Ao rss,comm | awk '/tamarin-prover|maude/ {s+=$1} END {print int(s/1024)}')
    (( mb > peak )) && peak=$mb
    if (( mb > MEM_LIMIT_MB )); then note="killed: memory over ${MEM_LIMIT_MB} MB"; stop_all; break; fi
    if (( $(date +%s) - start > TIME_LIMIT_S )); then note="killed: over ${TIME_LIMIT_S}s"; stop_all; break; fi
    sleep 5
  done
  wait "$pid" 2>/dev/null
  stop_all 2>/dev/null
  result=$(grep -E "^ +$lemma \((all-traces|exists-trace)\): " "$log" | tail -1 | sed 's/^ *//')
  [[ -z $result ]] && result="$lemma: no result"
  echo "$result  |  $(( $(date +%s) - start ))s  peak ${peak} MB  ${note}" >> "$SUMMARY"
done

echo "finished $(date '+%F %T')" >> "$SUMMARY"
