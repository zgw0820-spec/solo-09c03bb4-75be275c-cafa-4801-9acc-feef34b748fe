"""
采样存储。

只保留最近一次成功采样: 新采样安装后旧采样即退役并从磁盘删除;
换样时已经开始的解析持有旧采样的引用, 继续使用原采样直到结束后再清理。
采样落盘(meta.json + elf + maps.txt), API 重启后仍可凭采样号复查。
"""
from __future__ import annotations

import json
import logging
import queue
import shutil
import threading
from dataclasses import dataclass, field
from pathlib import Path

from .elfutil import LoadSegment
from .procfs import Mapping
from .symbolize import SampleSymbolizer

logger = logging.getLogger(__name__)


@dataclass
class Sample:
    id: str
    pid: int
    start_time: int
    boot_id: str | None
    exe_path: str
    created_at: str
    seq: int  # 单调递增(time_ns), 用于启动恢复时挑出最新采样
    directory: Path
    mappings: list[Mapping]
    loads: list[LoadSegment]
    refs: int = 0       # 进行中的解析(及创建者)持有的引用数
    retired: bool = False
    symbolizer: SampleSymbolizer | None = field(default=None, repr=False)
    _symbolizer_lock: threading.Lock = field(
        default_factory=threading.Lock, repr=False, compare=False
    )

    @property
    def elf_path(self) -> Path:
        return self.directory / "elf"

    def get_symbolizer(self) -> SampleSymbolizer:
        """本采样唯一的 addr2line 进程; 首次真正需要解析时启动, 之后一直复用。"""
        with self._symbolizer_lock:
            if self.symbolizer is None:
                self.symbolizer = SampleSymbolizer(self.elf_path)
            return self.symbolizer

    def meta(self) -> dict:
        return {
            "sample_id": self.id,
            "pid": self.pid,
            "start_time": self.start_time,
            "boot_id": self.boot_id,
            "exe_path": self.exe_path,
            "created_at": self.created_at,
            "seq": self.seq,
            "mappings": [m.as_dict() for m in self.mappings],
            "loads": [
                {"offset": s.offset, "vaddr": s.vaddr, "filesz": s.filesz} for s in self.loads
            ],
        }

    def save(self) -> None:
        tmp = self.directory / "meta.json.tmp"
        tmp.write_text(json.dumps(self.meta(), indent=2), encoding="utf-8")
        tmp.replace(self.directory / "meta.json")

    @classmethod
    def load(cls, directory: Path) -> "Sample":
        meta = json.loads((directory / "meta.json").read_text(encoding="utf-8"))
        if not (directory / "elf").is_file():
            raise ValueError("sample elf missing")
        return cls(
            id=meta["sample_id"],
            pid=meta["pid"],
            start_time=meta["start_time"],
            boot_id=meta.get("boot_id"),
            exe_path=meta["exe_path"],
            created_at=meta["created_at"],
            seq=meta["seq"],
            directory=directory,
            mappings=[
                Mapping(
                    start=int(m["start"], 16),
                    end=int(m["end"], 16),
                    offset=int(m["offset"], 16),
                    perms=m["perms"],
                    path=m["path"],
                )
                for m in meta["mappings"]
            ],
            loads=[LoadSegment(**s) for s in meta["loads"]],
        )


class SampleStore:
    def __init__(self, root: Path) -> None:
        self._root = Path(root)
        self._root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._current: Sample | None = None
        # 退役采样的回收(结束 addr2line、删材料)在后台做, 不拖慢新采样与复查请求。
        self._reap_queue: queue.Queue[Sample] = queue.Queue()
        self._reaper = threading.Thread(target=self._reap_loop, name="sample-reaper", daemon=True)
        self._reaper.start()
        self._restore_latest()

    def _restore_latest(self) -> None:
        """启动恢复: 只保留最新一次成功采样, 其余(含崩溃残留)一律清理。"""
        best: Sample | None = None
        for child in sorted(self._root.iterdir()):
            if not child.is_dir():
                continue
            try:
                sample = Sample.load(child)
            except Exception:
                shutil.rmtree(child, ignore_errors=True)
                continue
            if best is None or sample.seq > best.seq:
                if best is not None:
                    shutil.rmtree(best.directory, ignore_errors=True)
                best = sample
            else:
                shutil.rmtree(child, ignore_errors=True)
        self._current = best

    def new_sample_dir(self, sample_id: str) -> Path:
        directory = self._root / sample_id
        directory.mkdir(parents=True)
        return directory

    def install(self, sample: Sample) -> None:
        """换样: 新采样立即成为当前采样; 旧采样退役, 引用归零后后台回收。"""
        sample.save()
        with self._lock:
            old = self._current
            self._current = sample
            sample.refs += 1  # 创建者持有的一份引用, 由创建端点 release
            stale = None
            if old is not None:
                old.retired = True
                if old.refs == 0:
                    stale = old
        if stale is not None:
            self._reap(stale)

    def acquire_current(self) -> Sample | None:
        with self._lock:
            if self._current is None:
                return None
            self._current.refs += 1
            return self._current

    def acquire(self, sample_id: str) -> Sample | None:
        """凭采样号取当前采样; 已退役(被更新采样替换)的采样号取不到。"""
        with self._lock:
            cur = self._current
            if cur is None or cur.id != sample_id:
                return None
            cur.refs += 1
            return cur

    def release(self, sample: Sample) -> None:
        with self._lock:
            sample.refs -= 1
            stale = sample if (sample.retired and sample.refs <= 0) else None
        if stale is not None:
            self._reap(stale)

    def abandon(self, directory: Path) -> None:
        """采样失败时清理半成品目录。"""
        shutil.rmtree(directory, ignore_errors=True)

    def close(self) -> None:
        """进程退出前结束当前采样常驻的 addr2line; 材料保留, 重启后仍可复查。"""
        self._reap_queue.put(None)
        self._reaper.join(timeout=5.0)
        with self._lock:
            cur = self._current
        if cur is not None and cur.symbolizer is not None:
            cur.symbolizer.close()

    def _reap(self, sample: Sample) -> None:
        self._reap_queue.put(sample)

    def _reap_loop(self) -> None:
        while True:
            sample = self._reap_queue.get()
            if sample is None:
                return
            try:
                self._delete(sample)
            except Exception:  # noqa: BLE001 - 回收失败不应拖垮后台线程
                logger.exception("failed to reap sample %s", sample.id)

    def _delete(self, sample: Sample) -> None:
        # 引用已归零: 不会再有新请求使用它, 先结束它专属的 addr2line 进程, 再删材料。
        if sample.symbolizer is not None:
            sample.symbolizer.close()
        shutil.rmtree(sample.directory, ignore_errors=True)
