#!/usr/bin/env bash
# Prove the netcon v4 lemmas one at a time, unattended.
#
#   ./formal/run-proofs.sh
#   nohup bash formal/run-proofs.sh > formal/out/nohup.txt 2>&1 &
#
# One tamarin-prover runs at a time. Each lemma gets its own process, a time
# limit, a heap cap (HEAP, default 3g), and a watchdog that kills it if tamarin
# plus maude pass MEM_LIMIT_MB. Results go to formal/out/summary.txt as each
# lemma ends. On a 12 GB Linux machine: HEAP=8g MEM_LIMIT_MB=10000.
# Watch it with: tail -f formal/out/progress.txt (a line a minute, and each result).
#
# The security lemmas use formal/oracle.py to order Tamarin's goals. If a lemma
# fails within ORACLE_GRACE_S seconds with the oracle, it is retried without
# it. ORACLE=0 turns the oracle off. Lemmas already verified or falsified for
# the same model are skipped.

set -u
cd "$(dirname "$0")/.."

LEMMAS=(secret_ex secret_ek secret_eh secret_kem_x secret_lx secret_lk secret_lm
        secret_ce secret_cd secret_psk secret_kem_k secret_kem_m secret_kem_h
        executable
        sl_psk sl_x_e sl_x_d sl_k_e sl_k_d sl_h_e sl_h_d sl_m_e sl_m_d
        sc_psk sc_x sc_k sc_h sc_m
        al_psk al_e al_d al_unique
        ac_psk ac_x ac_k ac_m ac_unique)
TIME_LIMIT_S=${TIME_LIMIT_S:-10800}
MEM_LIMIT_MB=${MEM_LIMIT_MB:-4500}
HEAP=${HEAP:-3g}
OUT=${OUT:-formal/out}
ORACLE=${ORACLE:-1}
ORACLE_GRACE_S=${ORACLE_GRACE_S:-120}
ORACLE_PATH=$(pwd)/formal/oracle.py
SUMMARY=$OUT/summary.txt

if pgrep -x tamarin-prover >/dev/null || pgrep -f "bin/maude" >/dev/null; then
  echo "tamarin-prover or maude is already running; not starting a second one." >&2
  exit 1
fi

if [[ $ORACLE == 1 ]]; then
  if [[ ! -f $ORACLE_PATH ]] || ! command -v python3 >/dev/null; then
    echo "formal/oracle.py or python3 is missing; running without the oracle."
    ORACLE=0
  else
    chmod +x "$ORACLE_PATH"
  fi
fi

model_sum=$(cksum < formal/netcon-v4.spthy)
if [[ -f $OUT/model.cksum && "$(cat "$OUT/model.cksum")" != "$model_sum" ]]; then
  old=$OUT-$(date +%Y%m%d-%H%M%S)
  mv "$OUT" "$old"
  echo "The model changed; earlier results moved to $old."
fi
mkdir -p "$OUT"
echo "$model_sum" > "$OUT/model.cksum"
echo "started $(date '+%F %T')  limit ${TIME_LIMIT_S}s and ${MEM_LIMIT_MB} MB per lemma  oracle=${ORACLE}" >> "$SUMMARY"

stop_all() { pkill -x tamarin-prover; pkill -f "bin/maude"; }
trap 'stop_all 2>/dev/null' EXIT
trap 'echo "stopped $(date "+%F %T")" >> "$SUMMARY"; exit 130' INT TERM

if command -v caffeinate >/dev/null; then caffeinate -i -w $$ & fi

# run_lemma LEMMA USE_ORACLE: prove one lemma and set result, elapsed, peak, note.
run_lemma() {
  local lemma=$1 use_oracle=$2 log=$OUT/$1.txt
  local args=("--prove=$lemma")
  [[ $use_oracle == 1 ]] && args+=(--heuristic=o "--oraclename=$ORACLE_PATH")
  local start beat pid mb
  start=$(date +%s)
  beat=$start
  peak=0
  note=""
  tamarin-prover "${args[@]}" formal/netcon-v4.spthy +RTS "-M$HEAP" -N2 -RTS > "$log" 2>&1 &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    mb=$(ps -Ao rss,comm | awk '/tamarin-prover|maude/ {s+=$1} END {print int(s/1024)}')
    (( mb > peak )) && peak=$mb
    if (( mb > MEM_LIMIT_MB )); then note="killed: memory over ${MEM_LIMIT_MB} MB"; stop_all; break; fi
    if (( $(date +%s) - start > TIME_LIMIT_S )); then note="killed: over ${TIME_LIMIT_S}s"; stop_all; break; fi
    if (( $(date +%s) - beat >= 60 )); then
      beat=$(date +%s)
      echo "$(date '+%T')  $lemma  running $(( ($(date +%s) - start) / 60 )) min  ${mb} MB" | tee -a "$OUT/progress.txt"
    fi
    sleep 5
  done
  wait "$pid" 2>/dev/null
  stop_all 2>/dev/null
  elapsed=$(( $(date +%s) - start ))
  result=$(grep -E "^ +$lemma \((all-traces|exists-trace)\): " "$log" | tail -1 | sed 's/^ *//')
  [[ -z $result ]] && result="$lemma: no result"
  [[ $use_oracle == 1 ]] && note="oracle ${note}"
  return 0
}

for lemma in "${LEMMAS[@]}"; do
  log=$OUT/$lemma.txt
  if grep -qE "^ +$lemma \((all-traces|exists-trace)\): (verified|falsified)" "$log" 2>/dev/null; then
    echo "$lemma: already finished, skipped" >> "$SUMMARY"
    continue
  fi
  use_oracle=0
  [[ $ORACLE == 1 && $lemma != secret_* && $lemma != executable ]] && use_oracle=1
  run_lemma "$lemma" "$use_oracle"
  if [[ $use_oracle == 1 && $result != *verified* && $result != *falsified* ]] && (( elapsed < ORACLE_GRACE_S )); then
    cp "$log" "$OUT/$lemma.oracle-failed.txt"
    echo "$lemma: the oracle run ended after ${elapsed}s with no result; retrying without it" | tee -a "$SUMMARY" "$OUT/progress.txt"
    run_lemma "$lemma" 0
  fi
  echo "$result  |  ${elapsed}s  peak ${peak} MB  ${note}" | tee -a "$SUMMARY" "$OUT/progress.txt"
done

echo "finished $(date '+%F %T')" >> "$SUMMARY"
