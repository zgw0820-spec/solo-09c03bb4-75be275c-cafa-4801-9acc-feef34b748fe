"""
每个采样一个常驻 addr2line 进程, 同一时刻最多一个。

采样创建时随附的地址与之后按采样号复查的地址共用该进程, 新地址继续沿用(不重启);
同一采样的并发请求在进程内串行, 各自取走本批结果, 等待时间计入本批的解析时限。
批次到期或进程在解析中退出时只让该批报错, 并丢弃进程, 后续请求按需重新启动。
"""
from __future__ import annotations

import logging
import os
import selectors
import subprocess
import threading
from pathlib import Path
from time import monotonic

logger = logging.getLogger(__name__)

# 单批解析时限(秒), 从请求开始解析算起, 排队等候也计入。可用环境变量覆盖(测试用)。
RESOLVE_TIMEOUT_S = float(os.environ.get("RESOLVE_TIMEOUT_S", "120.0"))

_MAX_STDERR = 64 * 1024
_READ_CHUNK = 256 * 1024
CLOSE_WAIT_S = 2.0


class SymbolizeError(Exception):
    """解析失败(addr2line 不可用/输出异常等)。"""

    status = 500
    reason = "symbolize_failed"


class QueueTimeout(SymbolizeError):
    """排队等候超出本批时限; 只结束本批, 不影响正在解析的批次。"""

    status = 504
    reason = "queue_timeout"


class SymbolizeTimeout(SymbolizeError):
    """本批解析工作超出时限; 丢弃已超时的 addr2line 进程, 其他请求不受影响。"""

    status = 504
    reason = "symbolize_timeout"


class Addr2lineExited(SymbolizeError):
    """addr2line 在解析中退出; 只让该批报错, 后续请求会重新启动进程。"""

    status = 500
    reason = "addr2line_exited"


def _parse_location(loc: str) -> tuple[str | None, int | None]:
    loc = loc.split(" (discriminator", 1)[0].strip()
    if not loc or loc.startswith("??"):
        return None, None
    file, _, line_s = loc.rpartition(":")
    try:
        line = int(line_s)
    except ValueError:
        return None, None
    if line <= 0 or not file:
        return None, None
    return file, line


class SampleSymbolizer:
    """
    某个采样(某个 ELF)对应的常驻 addr2line 进程。

    进程按需启动并一直保留, 后续批次复用它; 同一时刻至多一个进程。
    """

    def __init__(self, elf_path: Path) -> None:
        self._elf_path = Path(elf_path)
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None
        self._closed = False

    # ---------- 对外接口 ----------

    def symbolize(
        self, vaddrs: list[int], deadline: float
    ) -> list[tuple[str | None, str | None, int | None]]:
        """
        用本采样的 addr2line 进程解析一批 ELF 虚拟地址, 返回与输入等长、同序的结果;
        无法解析的地址返回 (None, None, None)。

        deadline 是 monotonic 时间点: 排队等候与实际解析都必须在此前完成。
        排队超时只放弃本批; 解析超时/进程退出则丢弃进程, 后续请求会重新启动。
        """
        if not vaddrs:
            return []
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise QueueTimeout(
                "batch deadline already exhausted before addr2line was available "
                "(queue wait counts toward the deadline)"
            )
        if not self._lock.acquire(timeout=remaining):
            raise QueueTimeout(
                "timed out waiting for this sample's addr2line process; "
                "queue wait counts toward the batch deadline"
            )
        try:
            self._ensure_started(deadline)
            return self._exchange(vaddrs, deadline)
        except SymbolizeError:
            # 批次到期 / 进程中途退出 / 输出错位: 进程状态不可信, 丢弃它。
            # 排队超时不在此列(不会走到这里), 因此不影响正在解析的批次。
            self._discard_locked()
            raise
        finally:
            self._lock.release()

    def close(self) -> None:
        """
        采样回收时关闭进程: 先关 stdin(addr2line 读到 EOF 自行退出), 稍等后仍在则杀。
        回收只发生在引用归零之后; 若恰有批次仍占着进程, 最多等 CLOSE_WAIT_S 再强杀,
        不让关闭流程被单批时限拖住。
        """
        if not self._lock.acquire(timeout=CLOSE_WAIT_S):
            # 仍有批次在解析: 直接杀掉进程让该批按"解析中退出"报错, 其他请求不受影响。
            self._closed = True
            proc, self._proc = self._proc, None
            if proc is not None:
                proc.kill()
                _close_streams(proc)
            return
        try:
            if self._closed:
                return
            self._closed = True
            proc, self._proc = self._proc, None
        finally:
            self._lock.release()
        if proc is not None:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except OSError:
                pass
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    pass
            _close_streams(proc)

    # ---------- 内部实现 ----------

    def _ensure_started(self, deadline: float) -> None:
        if self._closed:
            raise SymbolizeError("sample symbolizer is closed")
        if self._proc is not None:
            if self._proc.poll() is None:
                self._drain_stderr()
                return
            # 上一批结束后进程自己退出了(如被外部杀掉): 静默回收, 本批另起一个。
            self._discard_locked()
        if monotonic() >= deadline:
            raise SymbolizeTimeout(
                "resolve deadline exceeded before addr2line could be started"
            )
        try:
            self._proc = subprocess.Popen(
                ["addr2line", "-a", "-f", "-C", "-e", str(self._elf_path)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                close_fds=True,
            )
        except FileNotFoundError:
            raise SymbolizeError("addr2line not found in PATH")
        except OSError as exc:
            raise SymbolizeError(f"cannot start addr2line: {exc}")
        for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
            if stream is not None:
                os.set_blocking(stream.fileno(), False)

    def _exchange(
        self, vaddrs: list[int], deadline: float
    ) -> list[tuple[str | None, str | None, int | None]]:
        """
        把本批地址写入常驻进程的 stdin, 按 "回显地址/函数/位置" 三元组读回本批输出。
        全程非阻塞 + 截止时间, 避免大输入与大输出互相等待造成死锁。
        """
        assert self._proc is not None
        proc = self._proc
        infd = proc.stdin.fileno()
        outfd = proc.stdout.fileno()
        errfd = proc.stderr.fileno()
        data = "".join(f"{v:#x}\n" for v in vaddrs).encode()
        need = 3 * len(vaddrs)

        out_buf = bytearray()
        err_buf = bytearray()
        lines: list[str] = []
        pos = 0
        selector = selectors.DefaultSelector()
        selector.register(outfd, selectors.EVENT_READ, "out")
        selector.register(errfd, selectors.EVENT_READ, "err")
        selector.register(infd, selectors.EVENT_WRITE, "in")
        try:
            while len(lines) < need:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise SymbolizeTimeout(
                        "addr2line did not finish this batch before its resolve deadline"
                    )
                events = selector.select(remaining)
                if not events:
                    raise SymbolizeTimeout(
                        "addr2line did not finish this batch before its resolve deadline"
                    )
                for key, _mask in events:
                    tag = key.data
                    if tag == "in":
                        try:
                            written = os.write(infd, data[pos:])
                        except BlockingIOError:
                            continue
                        except (BrokenPipeError, OSError):
                            raise Addr2lineExited(
                                _exit_message(proc, err_buf, "writing addresses")
                            )
                        pos += written
                        if pos >= len(data):
                            selector.unregister(infd)
                    elif tag == "out":
                        chunk = os.read(outfd, _READ_CHUNK)
                        if not chunk:
                            raise Addr2lineExited(
                                _exit_message(proc, err_buf, "reading results")
                            )
                        out_buf += chunk
                        _take_lines(out_buf, lines, need)
                    else:  # err
                        chunk = os.read(errfd, _READ_CHUNK)
                        if not chunk:
                            selector.unregister(errfd)
                        elif len(err_buf) < _MAX_STDERR:
                            err_buf += chunk[: _MAX_STDERR - len(err_buf)]
        finally:
            selector.close()

        if out_buf:
            # 读完本批应有的行后仍有输出, 说明与进程的输出流已错位, 不能继续复用。
            self._discard_locked()
            raise SymbolizeError("addr2line output stream desynchronized")

        return _parse_records(vaddrs, lines)

    def _drain_stderr(self) -> None:
        """空闲时顺手清掉 addr2line 的告警输出, 避免 stderr 积压占满管道。"""
        assert self._proc is not None and self._proc.stderr is not None
        fd = self._proc.stderr.fileno()
        try:
            while True:
                if not os.read(fd, _READ_CHUNK):
                    return
        except BlockingIOError:
            return
        except OSError:
            return

    def _discard_locked(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        if proc.poll() is None:
            proc.kill()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
        err = b""
        try:
            if proc.stderr is not None:
                err = proc.stderr.read() or b""
        except (OSError, ValueError):
            pass
        if err.strip():
            logger.warning("addr2line stderr: %s", err.decode("utf-8", "replace")[:1000])
        _close_streams(proc)


def _take_lines(buf: bytearray, lines: list[str], need: int) -> None:
    """从收件缓冲里按行取出, 只保留未成行的尾巴; 批量切分, 大输入下也不逐行搬移。"""
    if len(lines) >= need or b"\n" not in buf:
        return
    parts = bytes(buf).split(b"\n")
    tail = parts.pop()  # 最后一个换行之后的不完整片段
    take = parts[: need - len(lines)]
    lines.extend(p.decode("utf-8", "replace") for p in take)
    if len(parts) > len(take):
        # 本批应有的行已齐, 却还有多余的完整行: 留到收尾时判为输出错位。
        buf[:] = b"\n".join(parts[len(take):]) + b"\n" + tail
    else:
        buf[:] = tail


def _exit_message(proc: subprocess.Popen, err_buf: bytearray, stage: str) -> str:
    try:
        rc = proc.wait(timeout=0.5)
    except subprocess.TimeoutExpired:
        rc = None
    detail = err_buf.decode("utf-8", "replace").strip()
    msg = f"addr2line exited while {stage} (rc={rc})"
    if detail:
        msg += f": {detail[:300]}"
    return msg


def _parse_records(
    vaddrs: list[int], lines: list[str]
) -> list[tuple[str | None, str | None, int | None]]:
    out: list[tuple[str | None, str | None, int | None]] = []
    for i, vaddr in enumerate(vaddrs):
        echo, func, loc = lines[3 * i], lines[3 * i + 1], lines[3 * i + 2]
        echoed = echo.strip()
        try:
            if not echoed.lower().startswith("0x") or int(echoed, 16) != vaddr:
                raise ValueError
        except ValueError:
            raise SymbolizeError(
                f"addr2line echoed {echoed!r} for {vaddr:#x}; output stream desynchronized"
            )
        file, line = _parse_location(loc)
        func = func.strip()
        out.append((func if func and func != "??" else None, file, line))
    return out


def _close_streams(proc: subprocess.Popen) -> None:
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except (OSError, ValueError):
                pass
