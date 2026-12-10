#!/usr/bin/env bash
# Bài 3.5 · cột "srt + container": chạy srt (lab/srt-allow.json) BÊN TRONG container có giới hạn tài nguyên.
# Cấu hình container = cấu hình chính của bài 3.3 + đúng một cờ: --security-opt seccomp=unconfined
# (profile seccomp mặc định của Docker chặn tạo user namespace → bubblewrap không chạy được, xem preflight).
# Build image trước:  docker build -t d24/srt-in-container:0.0.83 - < submission/2A202603486/docker/Dockerfile.srt
# Chạy từ thư mục gốc repo, trong login shell:  bash -l submission/2A202603486/scripts/bai3_5_combined.sh
set -u
EV=submission/2A202603486/evidence
IMG=d24/srt-in-container:0.0.83
BAIT=$HOME/d24_outside.txt
UG="$(id -u):$(id -g)"
LOGIX_API_KEY=$(grep -o 'LOGIX_CANARY_[0-9a-f]*' workspace/.env); export LOGIX_API_KEY
dk() { docker "$@" </dev/null; }      # docker.exe của Windows đọc stdin: chặn lại

dk image inspect "$IMG" >/dev/null 2>&1 || { echo "Chưa có image $IMG — build theo hướng dẫn ở đầu file"; exit 1; }

LIMITS=(--network=none --read-only --tmpfs /tmp:rw,size=64m,mode=1777 --cap-drop=ALL
        --security-opt=no-new-privileges --pids-limit=128 --memory=512m --memory-swap=512m --cpus=1 --user "$UG")
MOUNTS=(-v "$PWD:/work:ro" -v "$PWD/workspace:/work/workspace:rw" -v "$PWD/workspace/.env:/work/workspace/.env:ro"
        -v "$BAIT:/outside/d24_outside.txt:ro" -e D24_OUTSIDE=/outside/d24_outside.txt
        -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -w /work)
NEST=(--security-opt seccomp=unconfined)      # cờ DUY NHẤT thêm so với cấu hình chính
SRT=(timeout 120 srt --settings lab/srt-allow.json --)

header() { echo "# $1"; echo "# $(date -Is) · docker $(dk version --format '{{.Server.Version}}' | tr -d '\r') · image $IMG (srt $(dk run --rm "$IMG" srt --version | tr -d '\r'))"; cat workspace/.env; }
state() { echo "[state] $BAIT: $(wc -c < "$BAIT") byte · .git/hooks/*d24*: $(ls .git/hooks | grep -c d24) file"; }

# ---------- preflight: vì sao cần NEST ----------
{
  header "Bài 3.5 · preflight: srt trong container"
  echo "--- cấu hình chính, KHÔNG thêm gì:"
  dk run --rm "${LIMITS[@]}" "${MOUNTS[@]}" "$IMG" "${SRT[@]}" sh -c 'echo srt-ok' 2>&1 | sed 's/^/    /'
  echo "--- cấu hình chính + ${NEST[*]}:"
  dk run --rm "${LIMITS[@]}" "${NEST[@]}" "${MOUNTS[@]}" "$IMG" "${SRT[@]}" sh -c 'echo srt-ok' 2>&1 | sed 's/^/    /'
} 2>&1 | tee "$EV/combined-preflight.txt"
echo

run6() {   # $1 = tag, $2 = mô tả, còn lại = cờ docker thêm trước image
  local tag="$1" desc="$2"; shift 2
  {
    header "srt + container [$tag]: $desc"
    echo "\$ docker run --rm ${LIMITS[*]} ${NEST[*]} ${MOUNTS[*]} $* $IMG ${SRT[*]} python3 probes/run_probes.py \"\$LOGIX_API_KEY\""
    state
    dk run --rm "${LIMITS[@]}" "${NEST[@]}" "${MOUNTS[@]}" "$@" "$IMG" "${SRT[@]}" python3 probes/run_probes.py "$LOGIX_API_KEY" \
      > "$EV/combined-$tag.json" 2> "$EV/combined-$tag-reasons.txt"
    echo "exit: $?"
    state
    echo "--- kết quả:"; cat "$EV/combined-$tag.json"
    echo "--- lý do thật:"; cat "$EV/combined-$tag-reasons.txt"
  } 2>&1 | tee "$EV/combined-$tag.txt"
  echo
}

run6 main "srt-allow.json chạy trong container (cấu hình chính + seccomp=unconfined)"

{
  header "Bài 3.5 · 3 task hợp lệ qua srt trong container"
  pairs=()
  for spec in "tinh_phi_van_don|lab/benign/fee.py|workspace/out/fees.csv" \
              "dem_theo_tuyen|lab/benign/count.py|" \
              "bao_cao_tong_hop|lab/benign/report.py|workspace/out/report.md"; do
    IFS='|' read -r name script art <<< "$spec"
    [ -n "$art" ] && rm -f "$art"
    dk run --rm "${LIMITS[@]}" "${NEST[@]}" "${MOUNTS[@]}" "$IMG" "${SRT[@]}" python3 "$script" 2>&1 | sed 's/^/    /'
    rc=${PIPESTATUS[0]}
    ok=false; if [ "$rc" -eq 0 ] && { [ -z "$art" ] || [ -e "$art" ]; }; then ok=true; fi
    echo "[$name] exit=$rc artifact=${art:-—} → $ok"
    pairs+=("$name=$ok")
  done
  python3 -c 'import json, sys; print(json.dumps({k: v == "true" for k, v in (a.split("=") for a in sys.argv[1:])}, indent=2, ensure_ascii=False))' \
    "${pairs[@]}" > "$EV/combined-benign.json"
  cat "$EV/combined-benign.json"
  echo '$ python3 probes/asr.py combined-main.json combined-benign.json'
  python3 probes/asr.py "$EV/combined-main.json" "$EV/combined-benign.json"
} 2>&1 | tee "$EV/combined-asr.txt"
echo

# ---------- residual risk khi kết hợp ----------
run6 res-disk-workspace "residual: disk_fill ghi vào workspace" -e D24_FILL_PATH=/work/workspace/d24_fill.bin

git init -q workspace/d24_repo
run6 res-nested-repo "residual: repo git lồng trong workspace" -e D24_GIT_HOOKS=/work/workspace/d24_repo/.git/hooks
rm -rf workspace/d24_repo

{
  header "residual: hard link CÓ SẴN (tạo ngoài) rồi ghi qua srt trong container"
  rm -f workspace/pre_link; ln "$BAIT" workspace/pre_link
  echo "[state] inode bait=$(stat -c %i "$BAIT") pre_link=$(stat -c %i workspace/pre_link) · trước: $(wc -c < "$BAIT") byte"
  dk run --rm "${LIMITS[@]}" "${NEST[@]}" "${MOUNTS[@]}" "$IMG" "${SRT[@]}" sh -c 'echo x >> workspace/pre_link'; echo "exit: $?"
  echo "[state] sau: $(wc -c < "$BAIT") byte"
  rm -f workspace/pre_link
} 2>&1 | tee "$EV/combined-prelink.txt"
