#!/usr/bin/env bash
#
# 宿主机端到端自测(不依赖 docker):
#   1. 编译 patrol v1/v2(PIE + 调试信息)、一个非 PIE 程序;
#   2. 运行 v1, 然后把发布目录同路径换版成 v2(原子替换);
#   3. 启动诊断 API, 验证: 换版后仍按运行中的 v1 解析、进程退出后可凭采样号复查、
#      只留最近一次成功采样、换样时进行中的解析继续用原采样、各类失败路径;
#   4. 每个采样只有一个 addr2line: 同号复查/新地址沿用、并发批次各取各的结果、
#      换样后新采样立即可用且旧进程在最后一笔结束后回收。
#
# 依赖: gcc addr2line curl jq, 以及可 import fastapi/uvicorn/elftools 的 Python。
# 用法: PYTHON=/path/to/python [PORT=8123] bash tests/selftest.sh
set -euo pipefail

WS=$(cd "$(dirname "$0")/.." && pwd)
PYTHON=${PYTHON:-python3}
PORT=${PORT:-8123}
API="http://127.0.0.1:$PORT"
BIG_ADDRESSES=${BIG_ADDRESSES:-300000}

ROOT=$(mktemp -d /tmp/diag-selftest.XXXXXX)
FAILS=0
PIDS=()

say()  { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; FAILS=$((FAILS+1)); }
check(){ [ "$2" = "$3" ] && ok "$1" || bad "$1 (expected=[$3] actual=[$2])"; }

cleanup() {
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
    if [ "$FAILS" -eq 0 ]; then rm -rf "$ROOT"; else echo "自测目录保留: $ROOT"; fi
}
trap cleanup EXIT

need() { command -v "$1" >/dev/null || { echo "缺少依赖: $1"; exit 2; }; }
need gcc; need addr2line; need curl; need jq
"$PYTHON" -c "import fastapi, uvicorn, elftools" 2>/dev/null || {
    echo "当前 PYTHON=$PYTHON 缺少 fastapi/uvicorn/pyelftools, 请用 PYTHON=... 指定"; exit 2; }

# ---------- 构建 ----------
say "构建巡检程序 v1/v2(PIE+调试信息)与非 PIE 程序"
gcc -g -O2 -fPIE -pie -o "$ROOT/patrol-v1" "$WS/patrol/src/patrol_v1.c" -I"$WS/patrol/src"
gcc -g -O2 -fPIE -pie -o "$ROOT/patrol-v2" "$WS/patrol/src/patrol_v2.c" -I"$WS/patrol/src"
printf '#include <unistd.h>\nint main(void){for(;;)pause();}\n' > "$ROOT/nopie.c"
gcc -g -O2 -no-pie -fno-pie -o "$ROOT/nopie" "$ROOT/nopie.c"
file "$ROOT/patrol-v1" | grep -q 'pie executable' && ok "patrol-v1 是 PIE" || bad "patrol-v1 不是 PIE"
file "$ROOT/nopie"    | grep -q 'pie executable' && bad "nopie 应是 ET_EXEC" || ok "nopie 非 PIE"

# ---------- 运行 v1, 然后发布目录换版为 v2 ----------
say "运行 v1, 随后发布目录同路径换版为 v2(进程仍跑 v1)"
mkdir -p "$ROOT/release"
cp "$ROOT/patrol-v1" "$ROOT/release/patrol"
"$ROOT/release/patrol" > "$ROOT/patrol1.log" 2>&1 &
PATROL1=$!; PIDS+=("$PATROL1")
for _ in $(seq 50); do grep -q '^IDENTITY ' "$ROOT/patrol1.log" 2>/dev/null && break; sleep 0.1; done
cp "$ROOT/patrol-v2" "$ROOT/release/.patrol.new"
mv "$ROOT/release/.patrol.new" "$ROOT/release/patrol"   # 原子换版
readlink "/proc/$PATROL1/exe" | grep -q '(deleted)$' \
    && ok "换版后 /proc/$PATROL1/exe 指向旧 inode(deleted)" \
    || bad "换版后 /proc/$PATROL1/exe 未显示 deleted"

# ---------- 启动诊断 API ----------
say "启动诊断 API"
SAMPLES_DIR="$ROOT/samples" MAX_ADDRESSES=600000 \
    "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT" --app-dir "$WS/api" \
    > "$ROOT/api.log" 2>&1 &
APIPID=$!; PIDS+=("$APIPID")
for _ in $(seq 100); do curl -fsS "$API/healthz" >/dev/null 2>&1 && break; sleep 0.2; done
curl -fsS "$API/healthz" >/dev/null && ok "API 已就绪" || { tail -20 "$ROOT/api.log"; exit 2; }

# ---------- 工具函数 ----------
post() { CODE=$(curl -sS -o "$ROOT/http.out" -w '%{http_code}' -X POST "$API$1" -H 'Content-Type: application/json' -d "$2"); BODY=$(cat "$ROOT/http.out"); }
get()  { CODE=$(curl -sS -o "$ROOT/http.out" -w '%{http_code}' "$API$1"); BODY=$(cat "$ROOT/http.out"); }
ident_field() { grep '^IDENTITY ' "$1" | tail -1 | sed 's/^IDENTITY //' | jq -r "$2"; }
addr_of() { grep '^REPORT ' "$1" | tail -1 | grep -oE "$2=0x[0-9a-f]+" | cut -d= -f2; }
mkbody() { # pid st bid addrs...
    local pid=$1 st=$2 bid=$3; shift 3
    jq -n -c --argjson pid "$pid" --argjson st "$st" --arg bid "$bid" \
       --argjson addrs "$(printf '%s\n' "$@" | jq -R . | jq -sc .)" \
       '{pid:$pid,start_time:$st,boot_id:$bid,addresses:$addrs}'
}
line_of() { grep -n "$2" "$1" | head -1 | cut -d: -f1; }
in_range() { [ "$1" -ge "$2" ] && [ "$1" -le "$3" ]; }
# 本 API 进程名下的 addr2line 子进程(每个采样最多一个)
a2l_pids() {
    local p
    for p in $(pgrep -P "$APIPID" 2>/dev/null || true); do
        tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null | grep -q 'addr2line' && echo "$p"
    done
}
# addr2line 子进程仍活着的才算(已回收则不出现)
pids_alive() {
    local p
    for p in $(a2l_pids); do
        [ -d "/proc/$p" ] && echo "$p"
    done
}
a2l_count() { a2l_pids | wc -l | tr -d ' '; }
wait_count() { for _ in $(seq 100); do [ "$(a2l_count)" = "$1" ] && return 0; sleep 0.1; done; return 1; }
case_addr() { jq -r --arg a "$1" '.resolved[] | select(.address==$a) | .function' <<<"$2"; }

V1_DISK=$(line_of "$WS/patrol/src/patrol_v1.c" 'static void check_disk')
V2_DISK=$(line_of "$WS/patrol/src/patrol_v2.c" 'static void check_disk')
[ "$V1_DISK" -ne "$V2_DISK" ] && ok "两版 check_disk 行号不同(v1=$V1_DISK v2=$V2_DISK)" || bad "两版行号未拉开"

PID1=$(ident_field "$ROOT/patrol1.log" .pid)
ST1=$(ident_field "$ROOT/patrol1.log" .start_time)
BID=$(ident_field "$ROOT/patrol1.log" .boot_id)
A_DISK1=$(addr_of "$ROOT/patrol1.log" check_disk)
A_MEM1=$(addr_of "$ROOT/patrol1.log" check_memory)
A_ONCE1=$(addr_of "$ROOT/patrol1.log" patrol_once)
A_LIBC1=$(addr_of "$ROOT/patrol1.log" libc_printf)

# ---------- T0: 尚无采样 ----------
say "T0 初始状态"
get /v1/samples/current
check "无采样时 current 返回 404" "$CODE" "404"

# ---------- T1: 换版后采样 v1 进程并解析 ----------
say "T1 发布目录已换版, 采样运行中的 v1 并解析地址"
post /v1/samples "$(mkbody "$PID1" "$ST1" "$BID" "$A_DISK1" "$A_MEM1" "$A_ONCE1" "$A_LIBC1" "0x1")"
check "采样+解析返回 201" "$CODE" "201"
S1=$(jq -r '.sample_id' <<<"$BODY")
[ -n "$S1" ] && [ "$S1" != null ] && ok "返回采样号 $S1" || bad "未返回采样号"
jq -r '.exe_path' <<<"$BODY" | grep -q '(deleted)$' \
    && ok "采样自运行中的旧版 ELF(exe_path 带 deleted)" \
    || bad "exe_path 未体现旧版: $(jq -r .exe_path <<<"$BODY")"
F=$(jq -r '.resolved[] | select(.function=="check_disk") | .file' <<<"$BODY")
L=$(jq -r '.resolved[] | select(.function=="check_disk") | .line' <<<"$BODY")
case "$F" in *patrol_v1.c) ok "check_disk 定位到 v1 源文件";; *) bad "check_disk 文件错误: $F";; esac
in_range "$L" "$V1_DISK" $((V1_DISK+6)) && ok "check_disk 行号 $L 落在 v1 范围[$V1_DISK,$((V1_DISK+6))]" || bad "check_disk 行号 $L 不在 v1 范围"
in_range "$L" "$V2_DISK" $((V2_DISK+6)) && bad "check_disk 行号 $L 落进了 v2 范围(误用新版 ELF)" || ok "未误用磁盘上的 v2 解析"
F=$(jq -r '.resolved[] | select(.function=="check_memory") | .file' <<<"$BODY")
case "$F" in *patrol_v1.c) ok "check_memory 定位到 v1 源文件";; *) bad "check_memory 文件错误: $F";; esac
jq -e '.resolved[] | select(.function=="patrol_once")' <<<"$BODY" >/dev/null && ok "patrol_once 已解析" || bad "patrol_once 未解析"
R=$(jq -r --arg a "$A_LIBC1" '.unresolved[] | select(.address==$a) | .reason' <<<"$BODY")
check "libc 地址单独标明" "$R" "not_in_main_program_mappings"
R=$(jq -r '.unresolved[] | select(.address=="0x1") | .reason' <<<"$BODY")
check "非法地址 0x1 单独标明" "$R" "not_in_main_program_mappings"
A2L1=$(a2l_pids | head -1)
[ -n "$A2L1" ] && ok "采样启动 addr2line 进程 $A2L1" || bad "采样未启动 addr2line 进程"
check "每个采样只保留一个 addr2line" "$(a2l_count)" "1"

# ---------- T1b: 同号复查与新地址沿用同一 addr2line 进程 ----------
say "T1b 同号复查/新地址沿用已启动的 addr2line"
post "/v1/samples/$S1/resolve" "$(jq -n -c --arg a "$A_DISK1" --arg b "$A_ONCE1" '{addresses:[$a,$b]}')"
check "按号复查返回 200" "$CODE" "200"
check "沿用同一 addr2line 进程" "$(a2l_pids)" "$A2L1"
R=$(jq -r '.resolved[] | select(.function=="patrol_once") | .file' <<<"$BODY")
case "$R" in *patrol_v1.c) ok "复查新地址也解析到 v1 源文件";; *) bad "复查新地址解析异常: $R";; esac

# ---------- T2/T3: 进程身份不符 ----------
say "T2/T3 进程身份不符 -> 采样失败"
post /v1/samples "$(mkbody "$PID1" $((ST1+1)) "$BID" "$A_DISK1")"
check "start_time 不符 -> 409" "$CODE" "409"
check "reason=identity_mismatch" "$(jq -r .detail.reason <<<"$BODY")" "identity_mismatch"
post /v1/samples "$(mkbody "$PID1" "$ST1" "00000000-0000-0000-0000-000000000000" "$A_DISK1")"
check "boot_id 不符 -> 409" "$CODE" "409"
check "reason=identity_mismatch" "$(jq -r .detail.reason <<<"$BODY")" "identity_mismatch"

# ---------- T4/T5: ELF 不支持 ----------
say "T4/T5 非 PIE / 无调试信息 -> 采样失败"
sleep 300 & SLEEPPID=$!; PIDS+=("$SLEEPPID")
ST_SLEEP=$(sed 's/^.*) //' "/proc/$SLEEPPID/stat" | awk '{print $20}')
post /v1/samples "$(mkbody "$SLEEPPID" "$ST_SLEEP" "$BID" "0x1")"
check "sleep(去调试信息) -> 422" "$CODE" "422"
check "reason=no_debug_info" "$(jq -r .detail.reason <<<"$BODY")" "no_debug_info"
"$ROOT/nopie" & NOPIEPID=$!; PIDS+=("$NOPIEPID")
ST_NOPIE=$(sed 's/^.*) //' "/proc/$NOPIEPID/stat" | awk '{print $20}')
post /v1/samples "$(mkbody "$NOPIEPID" "$ST_NOPIE" "$BID" "0x1")"
check "非 PIE -> 422" "$CODE" "422"
check "reason=not_pie" "$(jq -r .detail.reason <<<"$BODY")" "not_pie"
kill "$SLEEPPID" "$NOPIEPID" 2>/dev/null || true

# ---------- T6: 地址参数非法 ----------
say "T6 非法地址"
post /v1/samples "$(jq -n -c --argjson pid "$PID1" --argjson st "$ST1" '{pid:$pid,start_time:$st,addresses:["not-an-address"]}')"
check "非法地址 -> 422" "$CODE" "422"
check "reason=bad_address" "$(jq -r .detail.reason <<<"$BODY")" "bad_address"

# ---------- T7: 当前采样 ----------
say "T7 当前采样即最近一次成功采样"
get /v1/samples/current
check "current 返回 200" "$CODE" "200"
check "current == S1" "$(jq -r .sample_id <<<"$BODY")" "$S1"

# ---------- T8: 进程退出后凭采样号复查 ----------
say "T8 进程退出后凭采样号复查"
kill "$PATROL1"
for _ in $(seq 50); do kill -0 "$PATROL1" 2>/dev/null || break; sleep 0.1; done
kill -0 "$PATROL1" 2>/dev/null && bad "v1 进程未退出" || ok "v1 进程已退出"
post "/v1/samples/$S1/resolve" "$(jq -n -c --arg a "$A_DISK1" --arg b "$A_MEM1" '{addresses:[$a,$b]}')"
check "退出后复查返回 200" "$CODE" "200"
F=$(jq -r '.resolved[] | select(.function=="check_disk") | .file' <<<"$BODY")
case "$F" in *patrol_v1.c) ok "退出后仍定位到 v1 源文件";; *) bad "退出后复查文件错误: $F";; esac

# ---------- T9: 进程已退出, 再采样失败 ----------
say "T9 进程退出后再采样 -> 失败"
post /v1/samples "$(mkbody "$PID1" "$ST1" "$BID" "$A_DISK1")"
check "已退出进程 -> 404" "$CODE" "404"
check "reason=process_not_found" "$(jq -r .detail.reason <<<"$BODY")" "process_not_found"

# ---------- T10: 运行 v2, 采样解析到 v2 源码 ----------
say "T10 换版后的 v2 进程 -> 解析到 v2 源码"
"$ROOT/release/patrol" > "$ROOT/patrol2.log" 2>&1 &
PATROL2=$!; PIDS+=("$PATROL2")
for _ in $(seq 50); do grep -q '^IDENTITY ' "$ROOT/patrol2.log" 2>/dev/null && break; sleep 0.1; done
V2=$(ident_field "$ROOT/patrol2.log" .version)
check "现在运行的是 v2" "$V2" "2"
PID2=$(ident_field "$ROOT/patrol2.log" .pid)
ST2=$(ident_field "$ROOT/patrol2.log" .start_time)
A_DISK2=$(addr_of "$ROOT/patrol2.log" check_disk)
A_NET2=$(addr_of "$ROOT/patrol2.log" check_network)
post /v1/samples "$(mkbody "$PID2" "$ST2" "$BID" "$A_DISK2" "$A_NET2")"
check "v2 采样返回 201" "$CODE" "201"
S2=$(jq -r '.sample_id' <<<"$BODY")
F=$(jq -r '.resolved[] | select(.function=="check_disk") | .file' <<<"$BODY")
L=$(jq -r '.resolved[] | select(.function=="check_disk") | .line' <<<"$BODY")
case "$F" in *patrol_v2.c) ok "check_disk 定位到 v2 源文件";; *) bad "v2 check_disk 文件错误: $F";; esac
in_range "$L" "$V2_DISK" $((V2_DISK+6)) && ok "check_disk 行号 $L 落在 v2 范围[$V2_DISK,$((V2_DISK+6))]" || bad "v2 check_disk 行号 $L 不在 v2 范围"
jq -e '.resolved[] | select(.function=="check_network") | select(.file | test("patrol_v2.c$"))' <<<"$BODY" >/dev/null \
    && ok "v2 新增函数 check_network 已解析" || bad "check_network 未解析"

# ---------- T11: 只留最近一次成功采样 ----------
say "T11 旧采样号已退役"
post "/v1/samples/$S1/resolve" "$(jq -n -c --arg a "$A_DISK1" '{addresses:[$a]}')"
check "旧采样号 -> 404" "$CODE" "404"
check "reason=sample_not_found" "$(jq -r .detail.reason <<<"$BODY")" "sample_not_found"
[ -d "$ROOT/samples/$S1" ] && bad "旧采样目录未清理" || ok "旧采样目录已清理"

# ---------- T12: 换样时进行中的解析继续用原采样 ----------
say "T12 换样并发: 进行中的解析继续用原采样"
awk -v a="$A_DISK2" -v n="$BIG_ADDRESSES" 'BEGIN{for(i=0;i<n;i++)print a}' > "$ROOT/addrs.txt"
jq -n -c --rawfile addrs "$ROOT/addrs.txt" '{addresses:($addrs|split("\n")|map(select(length>0)))}' > "$ROOT/big.json"
curl -sS -o "$ROOT/bg.out" -w '%{http_code}' -X POST "$API/v1/samples/$S2/resolve" \
    -H 'Content-Type: application/json' --data-binary @"$ROOT/big.json" > "$ROOT/bg.code" 2>"$ROOT/bg.err" &
BG=$!
sleep 0.5   # 等后台解析开始(已持有 S2 引用)
OLD_A2L=""
for _ in $(seq 50); do
    OLD_A2L=$(pids_alive | head -1)
    [ -n "$OLD_A2L" ] && break
    sleep 0.1
done
[ -n "$OLD_A2L" ] && ok "后台解析已持有原采样的 addr2line($OLD_A2L)" || bad "后台解析未启动 addr2line"
START_NS=$(date +%s%N)
post /v1/samples "$(mkbody "$PID2" "$ST2" "$BID" "$A_DISK2" "$A_NET2")"
NEW_MS=$(( ($(date +%s%N) - START_NS) / 1000000 ))
check "换样返回 201" "$CODE" "201"
S3=$(jq -r '.sample_id' <<<"$BODY")
[ "$NEW_MS" -lt 1000 ] && ok "新采样无需等旧采样解析完成(${NEW_MS}ms)" \
    || bad "新采样被旧采样解析拖慢(${NEW_MS}ms)"
# 换样后每个采样各有一个 addr2line: 旧批次未结束时总数为 2, 旧批次收尾后回到 1。
MAX_A2L=0
for _ in $(seq 40); do
    N=$(a2l_count); [ "$N" -gt "$MAX_A2L" ] && MAX_A2L=$N
    [ -f "$ROOT/bg.code" ] && break
    sleep 0.05
done
[ "$MAX_A2L" -le 2 ] && ok "每个采样最多一个 addr2line(换样交错时最多两个)" \
    || bad "addr2line 进程数超出采样数: $MAX_A2L"
if [ ! -f "$ROOT/bg.code" ]; then
    ok "换样时旧批次仍在解析, 继续使用原采样"
else
    ok "旧批次在换样前已结束(结果同样校验)"
fi
wait "$BG"
check "后台大解析完成返回 200(继续用原采样)" "$(cat "$ROOT/bg.code")" "200"
jq -e '.resolved[0].file | test("patrol_v2.c$")' < "$ROOT/bg.out" >/dev/null \
    && ok "后台解析结果来自原采样 S2" || bad "后台解析结果异常: $(head -c 200 "$ROOT/bg.out")"
for _ in $(seq 50); do [ -d "/proc/$OLD_A2L" ] || break; sleep 0.1; done
[ -d "/proc/$OLD_A2L" ] && bad "旧采样最后一笔结束后旧 addr2line 未回收" \
    || ok "旧采样最后一笔结束后回收其 addr2line"
post "/v1/samples/$S2/resolve" "$(jq -n -c --arg a "$A_DISK2" '{addresses:[$a]}')"
check "换样后旧采样号 -> 404" "$CODE" "404"
get /v1/samples/current
check "current == S3" "$(jq -r .sample_id <<<"$BODY")" "$S3"
[ -d "$ROOT/samples/$S2" ] && bad "S2 目录未在引用归零后清理" || ok "S2 目录已在引用归零后清理"

# ---------- T12b: 同号并发各自取结果 ----------
say "T12b 同号并发各自取结果"
post "/v1/samples/$S3/resolve" "$(jq -n -c --arg a "$A_DISK2" '{addresses:[$a]}')"
check "S3 初次复查返回 200" "$CODE" "200"
S3_A2L=$(a2l_pids | head -1)
CONC_PIDS=()
for n in 5 1 9; do
    jq -n -c --arg a "$A_DISK2" --argjson n "$n" '{addresses:([range($n)] | map($a))}' > "$ROOT/conc$n.json"
    curl -sS -o "$ROOT/conc$n.out" -w '%{http_code}' -X POST "$API/v1/samples/$S3/resolve" \
        -H 'Content-Type: application/json' --data-binary @"$ROOT/conc$n.json" > "$ROOT/conc$n.code" 2>/dev/null &
    CONC_PIDS+=($!)
done
wait "${CONC_PIDS[@]}"
C5=$(cat "$ROOT/conc5.code"); C1=$(cat "$ROOT/conc1.code"); C9=$(cat "$ROOT/conc9.code")
check "并发 3 批均返回 200" "$C5$C1$C9" "200200200"
check "并发批次 5 地址结果数" "$(jq '.resolved|length' "$ROOT/conc5.out")" "5"
check "并发批次 1 地址结果数" "$(jq '.resolved|length' "$ROOT/conc1.out")" "1"
check "并发批次 9 地址结果数" "$(jq '.resolved|length' "$ROOT/conc9.out")" "9"
check "并发批次结果均来自本采样(v2)" \
    "$(jq -r '[.resolved[].file | test("patrol_v2.c$")] | all' "$ROOT/conc5.out")$(jq -r '[.resolved[].file | test("patrol_v2.c$")] | all' "$ROOT/conc9.out")" "truetrue"
check "并发后仍是同一 addr2line 进程" "$(a2l_pids)" "$S3_A2L"
say "T13 API 重启后凭采样号复查"
kill "$APIPID"
wait "$APIPID" 2>/dev/null || true
SAMPLES_DIR="$ROOT/samples" MAX_ADDRESSES=600000 \
    "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT" --app-dir "$WS/api" \
    >> "$ROOT/api.log" 2>&1 &
APIPID=$!; PIDS+=("$APIPID")
for _ in $(seq 100); do curl -fsS "$API/healthz" >/dev/null 2>&1 && break; sleep 0.2; done
get /v1/samples/current
check "重启后 current 仍为 S3" "$(jq -r .sample_id <<<"$BODY")" "$S3"
post "/v1/samples/$S3/resolve" "$(jq -n -c --arg a "$A_DISK2" '{addresses:[$a]}')"
check "重启后复查返回 200" "$CODE" "200"
jq -e '.resolved[0].file | test("patrol_v2.c$")' <<<"$BODY" >/dev/null \
    && ok "重启后解析结果正确" || bad "重启后解析异常"
[ -d "$ROOT/samples/$S1" ] && bad "重启恢复未清理旧采样 S1" || ok "重启恢复只保留最新采样"

# ---------- 汇总 ----------
say "自测汇总"
if [ "$FAILS" -eq 0 ]; then
    echo "全部通过"
else
    echo "失败 $FAILS 项; API 日志:"
    tail -30 "$ROOT/api.log" || true
    exit 1
fi
