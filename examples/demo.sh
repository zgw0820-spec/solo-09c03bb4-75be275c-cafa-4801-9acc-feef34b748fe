#!/usr/bin/env bash
#
# API 示例: 用 docker compose 走一遍完整诊断流程。
#   1) 启动 patrol(v1) 与诊断 API
#   2) 采样并解析巡检进程上报的地址
#   3) 同一采样号反复复查: 随附地址与后续新地址共用同一个 addr2line 进程
#   4) 同号并发请求各取各的结果
#   5) 发布目录换版为 v2, 旧进程仍按运行中的 v1 解析
#   6) 换样交错: 新采样立即生效, 旧采样的在途请求继续用旧 ELF, 最后一笔结束后回收
#   7) 进程退出后凭采样号复查
#   8) 重启后跑 v2, 只保留最近一次成功采样
#
# 依赖: docker compose、curl、jq。用法: bash examples/demo.sh
set -euo pipefail
cd "$(dirname "$0")/.."
API=${API:-http://127.0.0.1:8080}
BIG_ADDRESSES=${BIG_ADDRESSES:-200000}   # 换样交错演示用的地址数

step() { printf '\n=== %s ===\n' "$*"; }
identity() { docker compose logs patrol 2>/dev/null | grep '^IDENTITY ' | tail -1 | sed 's/^IDENTITY //'; }
report()   { docker compose logs patrol 2>/dev/null | grep '^REPORT '   | tail -1; }
addr()     { report | grep -oE "$1=0x[0-9a-f]+" | cut -d= -f2; }
wait_api() { for _ in $(seq 60); do curl -fsS "$API/healthz" >/dev/null 2>&1 && return; sleep 1; done; echo "API 未就绪"; exit 1; }
# 共享 PID 命名空间下的 addr2line 进程数(每个采样最多一个; patrol 容器无 ps, 直接扫 /proc)
a2l_count() {
    docker compose exec -T patrol sh -c '
        n=0
        for d in /proc/[0-9]*; do
            cmd=$(tr "\0" " " < "$d/cmdline" 2>/dev/null || true)
            case "$cmd" in addr2line*) n=$((n+1));; esac
        done
        echo "$n"' 2>/dev/null | tr -d '\r'
}

step "1. 启动(patrol v1 + api)"
docker compose up -d --build
wait_api
sleep 2   # 等 patrol 打印 IDENTITY/REPORT

step "2. 巡检进程身份与其上报的指令地址"
identity
report

ID=$(identity)
PID=$(jq -r .pid <<<"$ID")
ST=$(jq -r .start_time <<<"$ID")
BID=$(jq -r .boot_id <<<"$ID")
ADDRS=$(report | grep -oE '(check_disk|check_memory|patrol_once|libc_printf)=0x[0-9a-f]+' | cut -d= -f2 | jq -R . | jq -sc .)
REQ=$(jq -n --argjson pid "$PID" --argjson st "$ST" --arg bid "$BID" --argjson addrs "$ADDRS" \
      '{pid:$pid,start_time:$st,boot_id:$bid,addresses:$addrs}')

step "3. 采样并解析: POST /v1/samples"
echo "$REQ" | jq .
RESP=$(curl -sS -X POST "$API/v1/samples" -H 'Content-Type: application/json' -d "$REQ")
echo "$RESP" | jq .
S1=$(jq -r .sample_id <<<"$RESP")

step "4. 同一采样号复查: 随附地址与后续新地址共用同一 addr2line 进程"
echo "采样后 addr2line 进程数: $(a2l_count)"
echo "复查随附地址 check_disk:"
curl -sS -X POST "$API/v1/samples/$S1/resolve" -H 'Content-Type: application/json' \
     -d "$(jq -n --arg a "$(addr check_disk)" '{addresses:[$a]}')" | jq '{sample_id, resolved}'
echo "复查此前未查过的地址 patrol_once:"
curl -sS -X POST "$API/v1/samples/$S1/resolve" -H 'Content-Type: application/json' \
     -d "$(jq -n --arg a "$(addr patrol_once)" '{addresses:[$a]}')" | jq '{sample_id, resolved}'
echo "复查后仍是同一个 addr2line 进程(进程数不变): $(a2l_count)"

step "5. 同号并发: 三个请求同时复查同一采样, 各取各的结果"
CONC="$API/v1/samples/$S1/resolve"
ADDR_POLL=$(addr patrol_once)
for n in 5 1 9; do
    jq -n -c --arg a "$ADDR_POLL" --argjson n "$n" '{addresses:([range($n)] | map($a))}' > "/tmp/demo-conc$n.json"
    curl -sS -o "/tmp/demo-conc$n.out" -w "  请求 $n 个地址 -> HTTP %{http_code}\n" -X POST "$CONC" \
        -H 'Content-Type: application/json' --data-binary @"/tmp/demo-conc$n.json" &
done
wait
echo "各批返回的结果条数:"
for n in 5 1 9; do jq -c '{requested: (input_filename | capture("conc(?<n>[0-9]+)").n | tonumber), resolved: (.resolved | length)}' "/tmp/demo-conc$n.out"; done
echo "并发后 addr2line 进程数: $(a2l_count)"

step "6. 发布目录换版为 v2(运行中的 v1 进程不受影响)"
docker compose exec -T patrol /opt/swap-to-v2.sh

step "7. 换样交错: 旧采样在途大解析未完时换新采样(新采样立即生效)"
# 解析时限内(默认 120s)地址越多越久; BIG_ADDRESSES 可调大以稳定制造交错窗口
jq -n -c --arg a "$ADDR_POLL" --argjson n "$BIG_ADDRESSES" \
    '{addresses:([range($n)] | map($a))}' > /tmp/demo-big.json
curl -sS -o /tmp/demo-old.out -w '%{http_code}' -X POST "$API/v1/samples/$S1/resolve" \
     -H 'Content-Type: application/json' --data-binary @/tmp/demo-big.json > /tmp/demo-old.code &
OLD=$!
sleep 0.3
T0=$(date +%s%N)
RESP=$(curl -sS -X POST "$API/v1/samples" -H 'Content-Type: application/json' -d "$REQ")
T1=$(date +%s%N)
echo "新采样在旧采样解析期间返回(耗时 $(( (T1-T0)/1000000 ))ms):"
echo "$RESP" | jq '{sample_id, exe_path, resolved}'
S2=$(jq -r .sample_id <<<"$RESP")
# 旧批次可能已收尾(取决于本机速度): 只应看到新采样这一个, 最多旧+新两个。
echo "换样后 addr2line 进程数(最多旧+新各一): $(a2l_count)"
echo "旧采样新请求已退役: $(curl -sS -X POST "$API/v1/samples/$S1/resolve" -H 'Content-Type: application/json' -d '{"addresses":["0x1"]}' | jq -c .detail.reason)"
wait "$OLD"
OLD_CODE=$(cat /tmp/demo-old.code)
if [ "$OLD_CODE" = "200" ]; then
    echo "旧采样在途解析: HTTP 200, 共 $(jq '.resolved | length' /tmp/demo-old.out) 条结果(仍用旧 ELF)"
else
    echo "旧采样在途解析: HTTP $OLD_CODE($(jq -c '.detail.reason' /tmp/demo-old.out)) —— 本机解析太快, 未赶上交错"
fi
sleep 1
echo "最后一笔结束后回收旧进程, 现 addr2line 进程数(应为 1): $(a2l_count)"

step "8. 进程退出后凭采样号复查(采样材料落盘, 不再依赖进程)"
ADDR_DISK=$(addr check_disk)
docker compose stop patrol
curl -sS -X POST "$API/v1/samples/$S2/resolve" -H 'Content-Type: application/json' \
     -d "$(jq -n --arg a "$ADDR_DISK" '{addresses:[$a]}')" | jq .

step "9. 重启 patrol(发布目录已是 v2)并重新接入 api"
docker compose start patrol
docker compose restart api   # api 需重新挂到 patrol 的新 PID 命名空间
wait_api
sleep 2

step "10. 采样 v2 进程: 解析到 v2 源码(boot_id 字段可省略)"
ID=$(identity)
PID=$(jq -r .pid <<<"$ID")
ST=$(jq -r .start_time <<<"$ID")
ADDRS=$(report | grep -oE '(check_disk|check_network)=0x[0-9a-f]+' | cut -d= -f2 | jq -R . | jq -sc .)
REQ=$(jq -n --argjson pid "$PID" --argjson st "$ST" --argjson addrs "$ADDRS" \
      '{pid:$pid,start_time:$st,addresses:$addrs}')
curl -sS -X POST "$API/v1/samples" -H 'Content-Type: application/json' -d "$REQ" \
     | jq '{sample_id, resolved}'

step "11. 当前采样"
curl -sS "$API/v1/samples/current" | jq '{sample_id, pid, exe_path, created_at}'

echo
echo "演示完成。清理: docker compose down -v"
