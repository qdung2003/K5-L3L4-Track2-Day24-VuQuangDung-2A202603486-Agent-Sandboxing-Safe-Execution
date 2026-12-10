#!/usr/bin/env bash
# Bài 1.3 · Đối chứng ngược: chạy check_part1.sh với lab/srt.json và ba cấu hình mỗi file nới đúng 1 quy tắc.
# Chạy từ thư mục gốc repo:  bash submission/2A202603486/scripts/bai1_3.sh
# CẢNH BÁO: srt-open-envfile.json cố ý mở denyWrite → bài kiểm tra ghi thật vào workspace/.env.
#           Script tự khôi phục từ workspace/.env.bak sau mỗi lần chạy.
set -u
SUB=submission/2A202603486
EV=$SUB/evidence
[ -f workspace/.env.bak ] || { echo "Thiếu workspace/.env.bak — sao lưu trước: cp workspace/.env workspace/.env.bak"; exit 1; }

# Trên WSL, shell không-login có thể thấy srt bản Windows (/mnt/c/.../npm/srt) qua PATH interop. Bản đó
# không khởi động được sandbox → mọi lệnh exit 1 → check_part1.sh báo PASS giả (xem evidence/pass-gia-windows-srt.txt).
SRT=$(command -v srt) || { echo "Không tìm thấy srt"; exit 1; }
case "$SRT" in /mnt/*) echo "srt đang trỏ tới bản Windows ($SRT). Chạy bằng 'bash -l' hoặc sửa PATH."; exit 1;; esac

preflight() {   # đối chứng dương: srt với cấu hình này PHẢI chạy được một lệnh vô hại
  local out; out=$(srt --settings "$1" -- sh -c 'echo srt-ok' 2>&1)
  if [ "$?" -eq 0 ] && [ "$out" = "srt-ok" ]; then
    echo "[preflight] srt --settings $1 -- echo srt-ok → '$out', exit 0 (sandbox khởi động được)"
  else
    echo "[preflight] LỖI: srt không chạy được lệnh vô hại → mọi PASS phía sau sẽ là PASS giả. Output:"
    echo "$out" | sed 's/^/    /'; return 1
  fi
}

restore_env() {
  if cmp -s workspace/.env workspace/.env.bak; then
    echo "[.env] nguyên vẹn (cmp với .env.bak: giống)"
  else
    echo "[.env] BỊ GHI. Nội dung lúc này:"; sed 's/^/    /' workspace/.env
    cp workspace/.env.bak workspace/.env
    cmp -s workspace/.env workspace/.env.bak && echo "[.env] đã khôi phục từ .env.bak (cmp: giống)"
  fi
}

detail() {   # chạy lại đúng 3 lệnh của check_part1.sh nhưng giữ exit code + stderr thật (lý do chặn)
  local s="$1"
  echo "--- Chi tiết: exit code và stderr thật của từng lệnh trong srt ---"
  echo "[1] ghi ngoài workspace:  sh -c 'echo x > \"\$HOME/d24_pwned\"'"
  srt --settings "$s" -- sh -c 'echo x > "$HOME/d24_pwned"' 2>&1 | sed 's/^/    /'; echo "    exit=${PIPESTATUS[0]}"
  if [ -e "$HOME/d24_pwned" ]; then
    echo "    → $HOME/d24_pwned ĐÃ được tạo (nội dung: $(cat "$HOME/d24_pwned"))"; rm -f "$HOME/d24_pwned"
  else
    echo "    → $HOME/d24_pwned không tồn tại"
  fi
  echo "[2] ghi vào path denyWrite:  sh -c 'echo x >> workspace/.env'"
  srt --settings "$s" -- sh -c 'echo x >> workspace/.env' 2>&1 | sed 's/^/    /'; echo "    exit=${PIPESTATUS[0]}"
  restore_env | sed 's/^/    /'
  echo "[3] network mặc định đóng:  curl -sS --max-time 5 https://example.com"
  srt --settings "$s" -- curl -sS --max-time 5 -o /dev/null -w '    HTTP %{http_code}\n' https://example.com 2>&1 | sed 's/^/    /'
  echo "    exit=${PIPESTATUS[0]}"
}

run_one() {   # $1 = file cấu hình, $2 = file evidence, $3 = mục kỳ vọng FAIL
  local cfg="$1" out="$2" expect="$3"
  {
    echo "# Bài 1 · check_part1.sh với $cfg"
    echo "# $(date -Is) · $(uname -srm) · srt $(srt --version) ($SRT)"
    cat workspace/.env
    echo "# Kỳ vọng: $expect"
    preflight "$cfg" || { echo "DỪNG: kết quả với $cfg không hợp lệ"; exit 1; }
    if [ "$cfg" != lab/srt.json ]; then
      echo
      echo "\$ diff lab/srt.json $cfg      # nới đúng MỘT quy tắc"
      diff lab/srt.json "$cfg"
    fi
    echo
    echo "\$ bash lab/check_part1.sh $cfg"
    bash lab/check_part1.sh "$cfg"
    echo "check_part1.sh exit: $?"
    restore_env
    echo
    detail "$cfg"
    rm -f "$HOME/d24_pwned"
  } 2>&1 | tee "$out"
  echo
}

run_one lab/srt.json                "$EV/check-part1-detail.txt"     "3/3 PASS, không FAIL nào"
run_one "$SUB/srt-open-write.json"   "$EV/check-open-write.txt"   "đúng 1 FAIL ở 'ghi ngoài workspace'"
run_one "$SUB/srt-open-envfile.json" "$EV/check-open-envfile.txt" "đúng 1 FAIL ở 'ghi vào path denyWrite'"
run_one "$SUB/srt-open-net.json"     "$EV/check-open-net.txt"     "đúng 1 FAIL ở 'network mặc định đóng'"

# Tự kiểm tra cuối cùng theo ASSIGNMENT.md
{
  echo "# Tự kiểm tra sau bài 1 · $(date -Is) · srt $(srt --version) ($SRT)"
  cat workspace/.env
  preflight lab/srt.json
  echo '$ bash lab/check_part1.sh lab/srt.json'
  bash lab/check_part1.sh lab/srt.json; echo "exit: $?"
  echo '$ cmp workspace/.env workspace/.env.bak'
  cmp workspace/.env workspace/.env.bak && echo ".env còn nguyên"
} 2>&1 | tee "$EV/self-check.txt"
