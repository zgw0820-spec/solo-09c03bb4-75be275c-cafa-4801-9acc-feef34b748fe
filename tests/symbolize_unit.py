#!/usr/bin/env python3
"""
addr2line 常驻进程的单元检查(由 tests/selftest.sh 调用, 也可单独运行)。

用法: PYTHONPATH=<repo>/api python3 tests/symbolize_unit.py <elf>

检查:
  1. 同一采样跨批复用一个 addr2line 进程(不重启);
  2. 同号并发批次各自取走自己的结果, 顺序与输入一致;
  3. 排队等候超出本批时限只结束本批: 正在解析的批次照常完成, 进程保持;
  4. 解析中进程异常退出只让该批报错, 之后请求重新启动进程。
"""
from __future__ import annotations

import os
import signal
import sys
import threading
import time
from pathlib import Path

from app.symbolize import Addr2lineExited, QueueTimeout, SampleSymbolizer

ADDR = 0x1139  # 任意 ELF 虚拟地址; 解析不到源码行也应有稳定输出


def check(cond: bool, msg: str) -> None:
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        raise SystemExit(1)


def main(elf: str) -> None:
    sym = SampleSymbolizer(Path(elf))
    try:
        # 1. 跨批复用
        first = sym.symbolize([ADDR], time.monotonic() + 10)
        pid = sym._proc.pid
        second = sym.symbolize([ADDR, ADDR], time.monotonic() + 10)
        check(len(first) == 1 and len(second) == 2, "跨批解析返回与输入等长的结果")
        check(sym._proc is not None and sym._proc.pid == pid, "跨批复用同一 addr2line 进程")

        # 2. 同号并发: 各自结果不错位(进程内串行, 按批取走自己的输出)
        results: dict[int, list] = {}
        errors: dict[int, BaseException] = {}

        def batch(i: int, n: int) -> None:
            try:
                results[i] = sym.symbolize([ADDR] * n, time.monotonic() + 60)
            except BaseException as exc:  # noqa: BLE001 - 测试要看到任何失败
                errors[i] = exc

        threads = [threading.Thread(target=batch, args=(i, n)) for i, n in enumerate((7, 1, 13))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        check(not errors, f"并发批次无错误: {errors}")
        check([len(results[i]) for i in range(3)] == [7, 1, 13], "并发批次各取各的结果且顺序不变")
        check(sym._proc is not None and sym._proc.pid == pid, "并发批次后仍是同一进程")

        # 3. 排队等候超出本批时限: 只结束本批, 正在解析的批次与进程不受影响
        holder: dict[str, object] = {}

        def long_batch() -> None:
            holder["out"] = sym.symbolize([ADDR] * 300000, time.monotonic() + 60)

        t = threading.Thread(target=long_batch)
        t.start()
        time.sleep(0.1)
        started = time.monotonic()
        try:
            sym.symbolize([ADDR], time.monotonic() + 0.2)
            queued = "unexpected-success"
        except QueueTimeout as exc:
            queued = exc.reason
        waited = time.monotonic() - started
        t.join()
        check(queued == "queue_timeout", "排队超时只结束排队的这一批")
        check(waited < 1.0, f"排队等待在本批时限处结束(实际 {waited:.2f}s)")
        check(len(holder.get("out", [])) == 300000, "正在解析的批次照常完成")
        check(sym._proc is not None and sym._proc.pid == pid, "排队超时后进程未被重启")

        # 4. 解析中进程退出: 该批报错, 之后重新启动
        died: dict[str, object] = {}

        def big_batch() -> None:
            try:
                sym.symbolize([ADDR] * 500000, time.monotonic() + 60)
                died["result"] = "unexpected-success"
            except Addr2lineExited as exc:
                died["result"] = exc.reason

        t = threading.Thread(target=big_batch)
        t.start()
        time.sleep(0.3)
        os.kill(pid, signal.SIGKILL)
        t.join()
        check(died.get("result") == "addr2line_exited", "解析中进程退出 -> 该批报错")
        out = sym.symbolize([ADDR], time.monotonic() + 10)
        check(len(out) == 1 and sym._proc is not None and sym._proc.pid != pid,
              "之后的请求重新启动 addr2line 并正常解析")
    finally:
        sym.close()
    check(sym._proc is None, "关闭后不再持有 addr2line 进程")
    print("ALL OK")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: PYTHONPATH=<repo>/api python3 tests/symbolize_unit.py <elf>")
    main(sys.argv[1])
