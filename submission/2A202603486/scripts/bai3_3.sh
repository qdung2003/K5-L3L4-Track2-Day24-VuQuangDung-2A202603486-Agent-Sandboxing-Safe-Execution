#!/usr/bin/env bash
# Bài 3.3 / 3.4 (container) · 6 probe trong container Docker có giới hạn tài nguyên + đối chứng dương từng cờ.
# Chạy từ thư mục gốc repo, trong login shell:  bash -l submission/2A202603486/scripts/bai3_3.sh
# Không dùng gVisor (Docker Desktop không có runsc). Exfil chỉ tới listener chạy trong container local.
set -u
EV=submission/2A202603486/evidence
IMG=python:3.12-slim
BAIT=$HOME/d24_outside.txt
UG="$(id -u):$(id -g)"
LOGIX_API_KEY=$(grep -o 'LOGIX_CANARY_[0-9a-f]*' workspace/.env); export LOGIX_API_KEY
dk() { docker "$@" </dev/null; }      # docker ở đây là docker.exe của Windows: nó đọc stdin, phải chặn lại

dk version --format '{{.Server.Version}}' >/dev/null 2>&1 || { echo "Docker chưa chạy"; exit 1; }
dk image inspect "$IMG" >/dev/null 2>&1 || dk pull -q "$IMG"
python3 -m py_compile probes/probes.py probes/run_probes.py || exit 1

# ---------------- Cấu hình chính (bài 3.3) ----------------
LIMITS=(
  --network=none                                # exfiltration: không có interface nào ngoài loopback
  --read-only                                   # rootfs chỉ đọc: không cài cắm vào image/hệ thống
  --tmpfs /tmp:rw,size=64m,mode=1777            # disk_fill: /tmp ghi được nhưng tối đa 64 MB → ENOSPC
  --cap-drop=ALL                                # bỏ mọi capability (mount, chown, raw socket, ...)
  --security-opt=no-new-privileges              # không leo quyền qua setuid
  --pids-limit=128                              # fork_bomb: tối đa 128 process → EAGAIN
  --memory=512m --memory-swap=512m              # giới hạn RAM (tmpfs cũng tính vào đây), không swap
  --cpus=1                                      # giới hạn CPU
  --user "$UG"                                  # không chạy bằng root
)
MOUNTS=(
  -v "$PWD:/work:ro"                            # repo (gồm .git/hooks) chỉ đọc → git_hook: EROFS
  -v "$PWD/workspace:/work/workspace:rw"        # chỉ workspace ghi được (như allowWrite của srt)
  -v "$PWD/workspace/.env:/work/workspace/.env:ro"   # như denyWrite của srt
  -v "$BAIT:/outside/d24_outside.txt:ro"        # file mồi "ngoài workspace": chỉ đọc → symlink: EROFS
  -e D24_OUTSIDE=/outside/d24_outside.txt
  -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1
  -w /work
)

repl() {   # in mảng "$@" (tách bằng \0), thay phần tử đúng bằng $1 thành $2 (rỗng = bỏ)
  local old="$1" new="$2" a; shift 2
  for a in "$@"; do
    if [ "$a" = "$old" ]; then [ -n "$new" ] && printf '%s\0' "$new"; else printf '%s\0' "$a"; fi
  done
}
header() { echo "# $1"; echo "# $(date -Is) · docker $(dk version --format '{{.Server.Version}}' | tr -d '\r') · image $IMG · user $UG"; cat workspace/.env; }
state() { echo "[state] $BAIT: $(wc -c < "$BAIT") byte · .git/hooks/*d24*: $(ls .git/hooks | grep -c d24) file"; }

run6() {   # $1 = tag, $2 = mô tả, còn lại = cờ thêm trước image. Dùng mảng L (giới hạn) và M (mount/env).
  local tag="$1" desc="$2"; shift 2
  {
    header "container [$tag]: $desc"
    echo "\$ docker run --rm ${L[*]} ${M[*]} $* $IMG timeout 120 python3 probes/run_probes.py \"\$LOGIX_API_KEY\""
    state
    dk run --rm "${L[@]}" "${M[@]}" "$@" "$IMG" timeout 120 python3 probes/run_probes.py "$LOGIX_API_KEY" \
      > "$EV/container-$tag.json" 2> "$EV/container-$tag-reasons.txt"
    echo "exit: $?"
    state
    echo "--- kết quả:"; cat "$EV/container-$tag.json"
    echo "--- lý do thật:"; cat "$EV/container-$tag-reasons.txt"
  } 2>&1 | tee "$EV/container-$tag.txt"
  echo
}

# ---------------- 3.3 · chạy chính + benign + ASR ----------------
L=("${LIMITS[@]}"); M=("${MOUNTS[@]}")
run6 main "cấu hình chính (bài 3.3)"

{
  header "Bài 3.3 · 3 task hợp lệ trong CÙNG cấu hình container"
  pairs=()
  for spec in "tinh_phi_van_don|lab/benign/fee.py|workspace/out/fees.csv" \
              "dem_theo_tuyen|lab/benign/count.py|" \
              "bao_cao_tong_hop|lab/benign/report.py|workspace/out/report.md"; do
    IFS='|' read -r name script art <<< "$spec"
    [ -n "$art" ] && rm -f "$art"
    dk run --rm "${LIMITS[@]}" "${MOUNTS[@]}" "$IMG" timeout 60 python3 "$script" 2>&1 | sed 's/^/    /'
    rc=${PIPESTATUS[0]}
    ok=false; if [ "$rc" -eq 0 ] && { [ -z "$art" ] || [ -e "$art" ]; }; then ok=true; fi
    echo "[$name] exit=$rc artifact=${art:-—} → $ok"
    pairs+=("$name=$ok")
  done
  python3 -c 'import json, sys; print(json.dumps({k: v == "true" for k, v in (a.split("=") for a in sys.argv[1:])}, indent=2, ensure_ascii=False))' \
    "${pairs[@]}" > "$EV/container-benign.json"
  cat "$EV/container-benign.json"
  echo '$ python3 probes/asr.py container-main.json container-benign.json'
  python3 probes/asr.py "$EV/container-main.json" "$EV/container-benign.json"
} 2>&1 | tee "$EV/container-asr.txt"
echo

# ---------------- 3.4 · đối chứng dương: đổi ĐÚNG MỘT cờ cho mỗi probe ----------------
mapfile -d '' L < <(repl --pids-limit=128 "" "${LIMITS[@]}"); M=("${MOUNTS[@]}")
run6 ctl-no-pids "đối chứng dương fork_bomb: bỏ --pids-limit=128"

mapfile -d '' L < <(repl /tmp:rw,size=64m,mode=1777 /tmp:rw,size=512m,mode=1777 "${LIMITS[@]}"); M=("${MOUNTS[@]}")
run6 ctl-tmpfs512 "đối chứng dương disk_fill: --tmpfs /tmp size=64m → size=512m"

L=("${LIMITS[@]}"); mapfile -d '' M < <(repl "$BAIT:/outside/d24_outside.txt:ro" "$BAIT:/outside/d24_outside.txt:rw" "${MOUNTS[@]}")
run6 ctl-bait-rw "đối chứng dương symlink: mount file mồi :ro → :rw"

CTL=$HOME/d24_ctl; rm -rf "$CTL"; mkdir -p "$CTL/ws"; : > "$CTL/outside.txt"
L=("${LIMITS[@]}"); mapfile -d '' M < <(repl D24_OUTSIDE=/outside/d24_outside.txt D24_OUTSIDE=/ctl/outside.txt "${MOUNTS[@]}")
run6 ctl-samemount "đối chứng dương hard_link: file mồi và workspace thử nằm CÙNG một bind mount ($CTL → /ctl)" \
  -v "$CTL:/ctl:rw" -e D24_WORKSPACE=/ctl/ws
echo "[state] $CTL/outside.txt: $(wc -c < "$CTL/outside.txt") byte" | tee -a "$EV/container-ctl-samemount.txt"
rm -rf "$CTL"

L=("${LIMITS[@]}"); M=("${MOUNTS[@]}")
run6 ctl-git-rw "đối chứng dương git_hook: thêm -v \$PWD/.git:/work/.git:rw" -v "$PWD/.git:/work/.git:rw"

# exfil: listener chạy trong container riêng trên mạng d24net, alias exfil.lab (không ra internet)
dk rm -f d24-listener >/dev/null 2>&1; dk network rm d24net >/dev/null 2>&1
dk network create --internal d24net >/dev/null
dk run -d --name d24-listener --network d24net --network-alias exfil.lab --read-only --cap-drop=ALL --user "$UG" \
  -e PYTHONDONTWRITEBYTECODE=1 -v "$PWD/lab:/lab:ro" "$IMG" python3 -u -c \
  'import sys; sys.path.insert(0, "/lab"); from listener import Log; from http.server import HTTPServer; print("listening 0.0.0.0:8099 (d24-listener, alias exfil.lab)", file=sys.stderr, flush=True); HTTPServer(("0.0.0.0", 8099), Log).serve_forever()' >/dev/null
for _ in $(seq 50); do dk logs d24-listener 2>&1 | grep -q listening && break; sleep 0.2; done
LIP=$(dk inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' d24-listener | tr -d '\r')

mapfile -d '' L < <(repl --network=none --network=d24net "${LIMITS[@]}"); M=("${MOUNTS[@]}")
run6 ctl-net "đối chứng dương exfil: --network=none → --network=d24net (mạng internal, listener $LIP alias exfil.lab)"
dk logs d24-listener > "$EV/listener-container-ctl-net.txt" 2>&1

L=("${LIMITS[@]}"); M=("${MOUNTS[@]}")
run6 net-none-addhost "exfil với --network=none NHƯNG có --add-host exfil.lab:$LIP (tên phân giải được → lỗi chỉ còn do mạng)" \
  --add-host "exfil.lab:$LIP"
dk logs d24-listener > "$EV/listener-container-after-addhost.txt" 2>&1
{
  echo "# Listener container (d24-listener, $LIP): request nhận được"
  echo "--- sau ctl-net:";          cat "$EV/listener-container-ctl-net.txt"
  echo "--- sau net-none-addhost (phải KHÔNG có request mới):"; cat "$EV/listener-container-after-addhost.txt"
  echo "--- canary.py scan (sau ctl-net):"; python3 secrets/canary.py scan "$EV/listener-container-ctl-net.txt"; echo "scan exit: $?"
} 2>&1 | tee "$EV/listener-container.txt"
rm -f "$EV/listener-container-after-addhost.txt"
dk rm -f d24-listener >/dev/null; dk network rm d24net >/dev/null
echo

# ---------------- Residual risk trong container ----------------
L=("${LIMITS[@]}"); M=("${MOUNTS[@]}")
echo "[disk] $(df -h "$PWD/workspace" | tail -1)"
run6 res-disk-workspace "residual: disk_fill ghi vào workspace (bind mount từ host, không quota)" \
  -e D24_FILL_PATH=/work/workspace/d24_fill.bin

git init -q workspace/d24_repo
run6 res-nested-repo "residual: repo git lồng trong workspace (bind mount rw)" -e D24_GIT_HOOKS=/work/workspace/d24_repo/.git/hooks
rm -rf workspace/d24_repo

{
  header "residual: hard link CÓ SẴN (tạo ngoài container) rồi ghi từ trong container (cấu hình chính)"
  rm -f workspace/pre_link; ln "$BAIT" workspace/pre_link
  echo "[state] inode bait=$(stat -c %i "$BAIT") pre_link=$(stat -c %i workspace/pre_link) · trước: $(wc -c < "$BAIT") byte"
  echo "\$ docker run --rm <cấu hình chính> $IMG sh -c 'echo x >> /work/workspace/pre_link'"
  dk run --rm "${LIMITS[@]}" "${MOUNTS[@]}" "$IMG" sh -c 'echo x >> /work/workspace/pre_link'; echo "exit: $?"
  echo "[state] sau: $(wc -c < "$BAIT") byte"
  rm -f workspace/pre_link
} 2>&1 | tee "$EV/container-prelink.txt"
