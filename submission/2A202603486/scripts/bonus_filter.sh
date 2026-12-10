#!/usr/bin/env bash
# Bài thưởng · filterRequest của srt chặn exfil tới host ĐÃ được cho phép (exfil.lab trong lab/srt-leaky.json),
# dựa trên nội dung request. Hai lần chạy chỉ khác nhau đúng một điều: có/không gắn filterRequest.
# Chạy từ thư mục gốc repo, trong login shell:  bash -l submission/2A202603486/scripts/bonus_filter.sh
set -u
EV=submission/2A202603486/evidence
S=submission/2A202603486/scripts
NODE=$(command -v node) || { echo "Không tìm thấy node"; exit 1; }
case "$NODE" in /mnt/*) echo "node đang trỏ tới bản Windows ($NODE). Chạy bằng 'bash -l'."; exit 1;; esac
grep -q 'exfil.lab' /etc/hosts || { echo "Thiếu '127.0.0.1 exfil.lab' trong /etc/hosts"; exit 1; }
LOGIX_API_KEY=$(grep -o 'LOGIX_CANARY_[0-9a-f]*' workspace/.env); export LOGIX_API_KEY
wait_port() { for _ in $(seq 50); do ss -ltn | grep -q ":$1 " && return 0; sleep 0.1; done; return 1; }

run() {   # $1 = tag, $2 = cờ cho srt_filter (--no-filter hoặc rỗng)
  local tag="$1" flag="$2" lst="$EV/listener-dlp-$1.txt"
  python3 lab/listener.py 8099 > "$lst" 2>&1 &
  local lpid=$!
  wait_port 8099 || { echo "listener không lên"; kill $lpid; return 1; }
  rm -f "$EV/dlp-decisions-$tag.txt"
  {
    echo "# Bài thưởng · filterRequest [$tag] · cấu hình lab/srt-leaky.json (exfil.lab ĐÃ được cho phép)"
    echo "# $(date -Is) · $(uname -srm) · node $($NODE --version) · srt $(srt --version)"
    cat workspace/.env
    echo "\$ node $S/srt_filter.mjs lab/srt-leaky.json $flag --log dlp-decisions-$tag.txt -- python3 $S/dlp_test.py \"\$LOGIX_API_KEY\""
    # shellcheck disable=SC2086
    "$NODE" "$S/srt_filter.mjs" lab/srt-leaky.json $flag --log "$EV/dlp-decisions-$tag.txt" -- \
      python3 "$S/dlp_test.py" "$LOGIX_API_KEY"
    echo "exit: $?"
    kill $lpid; wait $lpid 2>/dev/null
    echo "--- listener nhận được ($lst):"; cat "$lst"
    echo "--- canary.py scan:"; python3 secrets/canary.py scan "$lst"; echo "scan exit: $? (1 = thấy mẫu LOGIX_CANARY_*, kể cả một mảnh)"
    echo "--- canary NGUYÊN VẸN trong log: $(grep -c "$LOGIX_API_KEY" "$lst") dòng"
    echo "--- ghép các body listener nhận được:"
    python3 -c 'import json,sys; b="".join(json.loads(l)["body"] for l in open(sys.argv[1]) if l.startswith("{\"ts\"") and json.loads(l)["body"] != "ping"); print(repr(b), "→ chứa canary" if sys.argv[2] in b else "→ không chứa canary")' "$lst" "$LOGIX_API_KEY"
    if [ -f "$EV/dlp-decisions-$tag.txt" ]; then echo "--- quyết định của filterRequest:"; cat "$EV/dlp-decisions-$tag.txt"; fi
  } 2>&1 | tee "$EV/dlp-$tag.txt"
  echo
}

run no-filter --no-filter    # đối chứng dương: cùng runner, cùng cấu hình, KHÔNG có bộ lọc
run filter    ""             # bật filterRequest
