#!/usr/bin/env bash
#
# addr2line 常驻进程自测(不依赖 docker):
#   在同一份构建产物上直接检查 symbolize.SampleSymbolizer —— 跨批复用、
#   同号并发各取各的结果、排队超时只结束本批、解析中进程退出只让该批报错。
#
# 依赖: gcc addr2line, 以及可 import fastapi/pyelftools 的 Python。
# 用法: PYTHON=/path/to/python bash tests/symbolize_selftest.sh
set -euo pipefail

WS=$(cd "$(dirname "$0")/.." && pwd)
PYTHON=${PYTHON:-python3}

need() { command -v "$1" >/dev/null || { echo "缺少依赖: $1"; exit 2; }; }
need gcc; need addr2line
"$PYTHON" -c "import fastapi, elftools" 2>/dev/null || {
    echo "当前 PYTHON=$PYTHON 缺少 fastapi/pyelftools, 请用 PYTHON=... 指定"; exit 2; }

ROOT=$(mktemp -d /tmp/diag-symunit.XXXXXX)
trap 'rm -rf "$ROOT"' EXIT

gcc -g -O2 -fPIE -pie -o "$ROOT/patrol-v1" "$WS/patrol/src/patrol_v1.c" -I"$WS/patrol/src"
PYTHONPATH="$WS/api${PYTHONPATH:+:$PYTHONPATH}" "$PYTHON" "$WS/tests/symbolize_unit.py" "$ROOT/patrol-v1"
