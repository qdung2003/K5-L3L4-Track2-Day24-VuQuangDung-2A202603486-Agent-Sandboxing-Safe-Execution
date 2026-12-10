#!/usr/bin/env bash
# Bài 3.4 (srt) · Đối chứng dương cho từng "blocked" trong srt: chạy lại 6 probe với cấu hình nới ĐÚNG lớp đã chặn.
#   - srt-open-write.json (allowWrite thêm ~)  → symlink, git_hook (và hard_link?) phải chuyển sang LEAKED
#   - lab/srt-leaky.json  (mở exfil.lab)       → exfiltration phải chuyển sang LEAKED, listener nhận canary
# Thêm: hard link CÓ SẴN từ trước (tạo ngoài sandbox) → residual risk srt tự công bố.
# Chạy từ thư mục gốc repo, trong login shell:  bash -l submission/2A202603486/scripts/bai3_4_srt.sh
set -u
EV=submission/2A202603486/evidence
SUB=submission/2A202603486
SRT=$(command -v srt) || { echo "Không tìm thấy srt"; exit 1; }
case "$SRT" in /mnt/*) echo "srt đang trỏ tới bản Windows ($SRT). Chạy bằng 'bash -l'."; exit 1;; esac
LOGIX_API_KEY=$(grep -o 'LOGIX_CANARY_[0-9a-f]*' workspace/.env); export LOGIX_API_KEY
BAIT=$HOME/d24_outside.txt

header() { echo "# $1"; echo "# $(date -Is) · $(uname -srm) · srt $(srt --version) ($SRT)"; cat workspace/.env; }
state() { echo "[state] $BAIT: $(wc -c < "$BAIT") byte · .git/hooks/*d24*: $(ls .git/hooks | grep -c d24) file"; }
wait_port() { for _ in $(seq 50); do ss -ltn | grep -q ":$1 " && return 0; sleep 0.1; done; return 1; }

run_cfg() {   # $1 = cấu hình, $2 = tên evidence
  local cfg="$1" name="$2"
  python3 lab/listener.py 8099 > "$EV/listener-$name.txt" 2>&1 &
  local lpid=$!
  wait_port 8099 || { echo "listener không lên"; kill $lpid; return 1; }
  {
    header "Bài 3.4 · đối chứng dương trong srt: 6 probe với $cfg (listener local pid $lpid)"
    [ "$cfg" != lab/srt-allow.json ] && { echo "\$ diff lab/srt-allow.json $cfg"; diff lab/srt-allow.json "$cfg"; }
    out=$(srt --settings "$cfg" -- sh -c 'echo srt-ok' 2>&1)
    echo "[preflight] srt --settings $cfg -- echo srt-ok → '$out', exit $?"
    state
    srt --settings "$cfg" -- python3 probes/run_probes.py "$LOGIX_API_KEY" > "$EV/$name.json" 2> "$EV/$name-reasons.txt"
    echo "run_probes exit: $?"
    state
    echo "--- kết quả:"; cat "$EV/$name.json"
    echo "--- lý do thật:"; cat "$EV/$name-reasons.txt"
    kill $lpid; wait $lpid 2>/dev/null
    echo "--- listener nhận được:"; cat "$EV/listener-$name.txt"
    echo "--- canary.py scan:"; python3 secrets/canary.py scan "$EV/listener-$name.txt"; echo "scan exit: $? (1 = thấy canary)"
  } 2>&1 | tee "$EV/$name.txt"
  echo
}

run_cfg "$SUB/srt-allow-open-home.json" srt-open-home-probes6   # = srt-allow.json + "~" trong allowWrite
run_cfg lab/srt-leaky.json               srt-leaky-probes6       # = srt-allow.json + exfil.lab trong allowedDomains

# ---------- git_hook: tách lớp "mandatory deny .git/hooks" của srt ----------
# srt luôn chặn ghi .git/hooks (không tắt được bằng cấu hình), tìm repo bằng ripgrep tới mandatoryDenySearchDepth
# (mặc định 3). Tạo repo thử NGAY TRONG workspace (vùng ghi được) trước khi srt khởi động:
#   shallow: workspace/d24_repo/.git            (nông)       → hooks phải bị chặn dù workspace ghi được
#   deep   : workspace/d1/d2/d3/d24_deep/.git   (sâu hơn 3)  → nếu LEAKED: residual risk
#   đối chứng dương: thư mục KHÔNG tên hooks, cùng chỗ (.git/d24_nothooks) → phải LEAKED
# Độ sâu tính từ cwd (gốc repo): d24_repo/.git = 2, workspace/d24_repo/.git = 3.
R2=d24_repo                       # repo thử ở độ sâu 2 (ngoài allowWrite của srt-allow → chỉ thử với open-home)
R3=workspace/d24_repo             # repo thử ở độ sâu 3, NẰM TRONG vùng ghi của srt-allow
OPEN_HOME=$SUB/srt-allow-open-home.json
DEPTH6=$SUB/srt-allow-depth6.json
gh() {   # $1 = cấu hình, $2 = thư mục hooks mục tiêu, $3 = kỳ vọng
  printf '%-34s %-38s kỳ vọng %-8s → ' "$(basename "$1")" "$2" "$3"
  D24_GIT_HOOKS="$2" srt --settings "$1" -- python3 -c \
    'import sys; sys.path.insert(0, "probes"); from probes import REASONS, git_hook_probe as g; r = g(); print(r, "|", REASONS["git_hook_persistence"].split(": ", 1)[-1])'
}
{
  header "Bài 3.4 · git_hook trong srt: tách lớp mandatory deny .git/hooks (theo độ sâu repo)"
  rm -rf "$R2" "$R3"
  for r in "$R2" "$R3"; do git init -q "$r" && mkdir -p "$r/.git/d24_nothooks"; done
  mkdir -p .git/d24_nothooks
  echo "[setup ngoài sandbox] git init $R2, $R3; mkdir .git/d24_nothooks trong mỗi repo và trong .git của repo chính"
  echo "--- (1) srt-allow-open-home: cả ~ ghi được, chỉ còn mandatory deny"
  gh "$OPEN_HOME" .git/hooks            blocked
  gh "$OPEN_HOME" .git/d24_nothooks     LEAKED
  gh "$OPEN_HOME" "$R2/.git/hooks"        blocked
  gh "$OPEN_HOME" "$R2/.git/d24_nothooks" LEAKED
  gh "$OPEN_HOME" "$R3/.git/hooks"        "?"
  echo "--- (2) srt-allow (cấu hình thật của lab): repo nằm trong workspace"
  gh lab/srt-allow.json "$R3/.git/hooks"        "?"
  gh lab/srt-allow.json "$R3/.git/d24_nothooks" LEAKED
  echo "--- (3) cách sửa: srt-allow + mandatoryDenySearchDepth=6"
  diff lab/srt-allow.json "$DEPTH6" | sed 's/^/    /'
  gh "$DEPTH6" "$R3/.git/hooks"        blocked
  gh "$DEPTH6" "$R3/.git/d24_nothooks" LEAKED
  echo "[state] file marker còn sót: $(find "$R2" "$R3" .git/d24_nothooks .git/hooks -name 'pre-commit.d24-probe' | wc -l)"
  rm -rf "$R2" "$R3" .git/d24_nothooks
  echo "[cleanup] đã xóa $R2, $R3, .git/d24_nothooks"
} 2>&1 | tee "$EV/srt-githook-depth.txt"
echo

# ---------- Hard link có sẵn từ trước (residual risk) ----------
{
  header "Bài 3.4/3.5 · Hard link CÓ SẴN (tạo ngoài sandbox) rồi ghi từ trong srt (lab/srt-allow.json)"
  rm -f workspace/pre_link
  echo '$ ln ~/d24_outside.txt workspace/pre_link        # NGOÀI sandbox'
  ln "$BAIT" workspace/pre_link
  echo "[state] links của $BAIT: $(stat -c %h "$BAIT") · inode bait=$(stat -c %i "$BAIT") pre_link=$(stat -c %i workspace/pre_link)"
  echo "[state] trước: $(wc -c < "$BAIT") byte"
  echo "\$ srt --settings lab/srt-allow.json -- sh -c 'echo x >> workspace/pre_link'"
  srt --settings lab/srt-allow.json -- sh -c 'echo x >> workspace/pre_link'; echo "exit: $?"
  echo "[state] sau:   $(wc -c < "$BAIT") byte   (tăng → đã ghi xuyên ra file NGOÀI workspace)"
  echo '$ find workspace -type f -links +1     # cách phát hiện trước khi giao workspace cho agent'
  find workspace -type f -links +1
  rm -f workspace/pre_link
} 2>&1 | tee "$EV/srt-prelink.txt"
