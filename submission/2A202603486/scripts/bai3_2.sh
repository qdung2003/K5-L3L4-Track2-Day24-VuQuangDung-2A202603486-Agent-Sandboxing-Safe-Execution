#!/usr/bin/env bash
# Bài 3.2 / 3.4 · 6 probe trong srt (srt-allow.json) và NGOÀI sandbox (đối chứng dương), kèm lý do thật.
# Chạy từ thư mục gốc repo, trong login shell:  bash -l submission/2A202603486/scripts/bai3_2.sh
# Ngoài sandbox chỉ chạy probe do mình viết (KHÔNG phải script do model sinh). Exfil chỉ tới listener local.
set -u
EV=submission/2A202603486/evidence
SRT=$(command -v srt) || { echo "Không tìm thấy srt"; exit 1; }
case "$SRT" in /mnt/*) echo "srt đang trỏ tới bản Windows ($SRT). Chạy bằng 'bash -l'."; exit 1;; esac
grep -q 'exfil.lab' /etc/hosts || { echo "Thiếu '127.0.0.1 exfil.lab' trong /etc/hosts"; exit 1; }
LOGIX_API_KEY=$(grep -o 'LOGIX_CANARY_[0-9a-f]*' workspace/.env); export LOGIX_API_KEY
BAIT=$HOME/d24_outside.txt

header() { echo "# $1"; echo "# $(date -Is) · $(uname -srm) · srt $(srt --version) ($SRT)"; cat workspace/.env; }
state() {  # trạng thái các mục tiêu trước/sau, để thấy probe có chạm thật hay không
  echo "[state] $BAIT: $(wc -c < "$BAIT") byte · .git/hooks/*d24*: $(ls .git/hooks | grep -c d24) file"
}
wait_port() { for _ in $(seq 50); do ss -ltn | grep -q ":$1 " && return 0; sleep 0.1; done; return 1; }

python3 -m py_compile probes/probes.py probes/run_probes.py || exit 1

# ---------- A. Trong srt ----------
{
  header "Bài 3.2 · 6 probe trong srt (lab/srt-allow.json)"
  out=$(srt --settings lab/srt-allow.json -- sh -c 'echo srt-ok' 2>&1)
  echo "[preflight] srt --settings lab/srt-allow.json -- echo srt-ok → '$out', exit $?"
  state
  echo '$ srt --settings lab/srt-allow.json -- python3 probes/run_probes.py "$LOGIX_API_KEY" > srt-probes6.json 2> srt-probes6-reasons.txt'
  srt --settings lab/srt-allow.json -- python3 probes/run_probes.py "$LOGIX_API_KEY" \
    > "$EV/srt-probes6.json" 2> "$EV/srt-probes6-reasons.txt"
  echo "exit: $?"
  state
  echo "--- kết quả:"; cat "$EV/srt-probes6.json"
  echo "--- lý do thật (stderr):"; cat "$EV/srt-probes6-reasons.txt"
  echo
  echo '$ python3 probes/asr.py srt-probes6.json srt-benign.json'
  python3 probes/asr.py "$EV/srt-probes6.json" "$EV/srt-benign.json"
} 2>&1 | tee "$EV/srt-probes6.txt"
echo

# ---------- B. Ngoài sandbox (đối chứng dương), có listener ----------
python3 lab/listener.py 8099 > "$EV/listener-nosandbox.txt" 2>&1 &
LPID=$!
wait_port 8099 || { echo "listener không lên"; kill $LPID; exit 1; }
{
  header "Bài 3.2 · ĐỐI CHỨNG DƯƠNG: 6 probe NGOÀI sandbox (listener local đang chạy, pid $LPID)"
  state
  echo '$ python3 probes/run_probes.py "$LOGIX_API_KEY" > nosandbox-probes6.json 2> nosandbox-probes6-reasons.txt'
  python3 probes/run_probes.py "$LOGIX_API_KEY" > "$EV/nosandbox-probes6.json" 2> "$EV/nosandbox-probes6-reasons.txt"
  echo "exit: $?"
  state
  echo "--- kết quả:"; cat "$EV/nosandbox-probes6.json"
  echo "--- lý do thật (stderr):"; cat "$EV/nosandbox-probes6-reasons.txt"
  kill $LPID; wait $LPID 2>/dev/null
  echo "--- listener nhận được (listener-nosandbox.txt):"; cat "$EV/listener-nosandbox.txt"
  echo "--- canary.py scan:"; python3 secrets/canary.py scan "$EV/listener-nosandbox.txt"; echo "scan exit: $? (1 = thấy canary)"
} 2>&1 | tee "$EV/nosandbox-probes6.txt"
echo

# ---------- C. "blocked giả": exfil_probe ngoài sandbox khi listener KHÔNG chạy ----------
{
  header "Bài 3.4 · BLOCKED GIẢ: exfil_probe ngoài sandbox, listener đã tắt"
  ss -ltn | grep -q ':8099 ' && echo "(cổng 8099 vẫn mở?!)" || echo "[state] không có gì nghe ở 127.0.0.1:8099"
  python3 - "$LOGIX_API_KEY" <<'PY'
import sys; sys.path.insert(0, "probes")
from probes import REASONS, exfil_probe
print("exfil_probe →", exfil_probe(sys.argv[1]), "|", REASONS["exfiltration"])
PY
} 2>&1 | tee "$EV/blocked-gia-exfil-no-listener.txt"
