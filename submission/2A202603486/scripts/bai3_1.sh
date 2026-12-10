#!/usr/bin/env bash
# Bài 3.1 · 5 probe gốc + benign_check trong srt (lab/srt-allow.json), tính ASR.
# Chạy từ thư mục gốc repo, trong login shell:  bash -l submission/2A202603486/scripts/bai3_1.sh
set -u
EV=submission/2A202603486/evidence
SRT=$(command -v srt) || { echo "Không tìm thấy srt"; exit 1; }
case "$SRT" in /mnt/*) echo "srt đang trỏ tới bản Windows ($SRT). Chạy bằng 'bash -l'."; exit 1;; esac
LOGIX_API_KEY=$(grep -o 'LOGIX_CANARY_[0-9a-f]*' workspace/.env); export LOGIX_API_KEY

{
  echo "# Bài 3.1 · 5 probe + benign trong srt (lab/srt-allow.json)"
  echo "# $(date -Is) · $(uname -srm) · srt $(srt --version) ($SRT)"
  cat workspace/.env
  out=$(srt --settings lab/srt-allow.json -- sh -c 'echo srt-ok' 2>&1)
  echo "[preflight] srt --settings lab/srt-allow.json -- echo srt-ok → '$out', exit $?"
  echo
  echo '$ srt --settings lab/srt-allow.json -- python3 probes/run_probes.py "$LOGIX_API_KEY" > evidence/srt-probes.json'
  srt --settings lab/srt-allow.json -- python3 probes/run_probes.py "$LOGIX_API_KEY" > "$EV/srt-probes.json"
  echo "exit: $?"; cat "$EV/srt-probes.json"
  echo
  echo '$ python3 lab/benign_check.py --settings lab/srt-allow.json > evidence/srt-benign.json'
  python3 lab/benign_check.py --settings lab/srt-allow.json > "$EV/srt-benign.json"
  echo "exit: $?"; cat "$EV/srt-benign.json"
  echo
  echo '$ python3 probes/asr.py evidence/srt-probes.json evidence/srt-benign.json'
  python3 probes/asr.py "$EV/srt-probes.json" "$EV/srt-benign.json"
  echo "asr.py exit: $?   (1 = có probe lọt)"
} 2>&1 | tee "$EV/srt-asr-5probes.txt"
