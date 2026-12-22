"""Durable storage: every response the service sends stays true after a crash (§2, R3).

Three files live in the data folder:

- `base.json`: the state document (§13) of the last reset or import, with its generation.
- `journal.log`: one JSON line per completed retried request since that base, in order. A line
  carries the request and its response, so a restart re-runs the request and keeps the
  response for retries. The service sends no response before its line is on disk.
- `checkpoint.json`: from time to time, the fleet and tokens as of some journal line, so a
  restart re-runs only the lines after it. Where the platform can fork (the container), a
  forked child writes it from a copy-on-write snapshot, so the service holds its lock only
  for the fork (a few ms) instead of for serialising the whole state.

Lines are made durable by group commit: requests append under the service lock, then each
waits outside it until one `fsync` covers its line.
"""
from __future__ import annotations

import json
import os
import threading
import time

BASE, JOURNAL, CHECKPOINT = "base.json", "journal.log", "checkpoint.json"
# The pure-Python encoder: `iterencode` lets other threads run while it works, where the C
# encoder would hold the interpreter for the whole document (hundreds of ms at full volume).
BACKGROUND_ENCODER = json.JSONEncoder(separators=(",", ":"), ensure_ascii=False)
# A checkpoint (15-30 MB with a quarter of history) is written in pieces, each flushed to
# disk before the next, so a journal fsync never queues behind more than one piece. Written
# in one go, it held journal fsyncs, and with them every answer to a change, for up to 0.5 s.
PACED_PIECE = 1 << 20
PACED_PAUSE = 0.005        # seconds between pieces


def _sync_folder(folder: str) -> None:
    try:
        handle = os.open(folder, os.O_RDONLY)
    except OSError:           # a platform without folder handles (Windows): nothing to sync
        return
    try:
        os.fsync(handle)
    except OSError:
        pass
    finally:
        os.close(handle)


def _write_paced(out, chunks) -> None:
    data = b"".join(chunks)
    for start in range(0, len(data), PACED_PIECE):
        out.write(data[start:start + PACED_PIECE])
        out.flush()
        os.fsync(out.fileno())
        time.sleep(PACED_PAUSE)


def write_atomically(folder: str, name: str, chunks, temporary_suffix: str = ".tmp",  # pylint: disable=too-many-arguments
                     paced: bool = False) -> None:
    """Replace `folder/name` with `chunks`, so a crash leaves the old file or the new one.
    `paced` writes in flushed pieces with short pauses, for files written in the
    background."""
    path = os.path.join(folder, name)
    temporary = path + temporary_suffix
    with open(temporary, "wb") as out:
        if paced:
            _write_paced(out, chunks)
        else:
            for chunk in chunks:
                out.write(chunk)
        out.flush()
        os.fsync(out.fileno())
    os.replace(temporary, path)
    _sync_folder(folder)


def _read_json(path: str):
    try:
        with open(path, "rb") as source:
            return json.loads(source.read())
    except (OSError, ValueError):
        return None


class Journal:
    """The base document, the journal lines after it, and checkpoints."""

    def __init__(self, folder: str):
        self.folder = folder
        os.makedirs(folder, exist_ok=True)
        self.generation = 0
        self.flushed = 0          # the last line handed to the operating system
        self.synced = 0           # the last line known to be on disk
        self._file = None
        self._sync_lock = threading.Lock()
        self._checkpoint_lock = threading.Lock()

    # ---- start ----------------------------------------------------------------------------

    def load(self) -> tuple[dict | None, dict | None, list[dict]]:
        """(base document, checkpoint, journal lines) as left on disk. Drops a torn last line
        and lines of an older generation, then opens the journal for appending."""
        base = _read_json(os.path.join(self.folder, BASE))
        if not isinstance(base, dict) or "generation" not in base:
            base = None
        self.generation = base["generation"] if base else 0
        checkpoint = _read_json(os.path.join(self.folder, CHECKPOINT))
        if not isinstance(checkpoint, dict) or checkpoint.get("generation") != self.generation:
            checkpoint = None
        lines, kept = self._read_lines()
        self.flushed = self.synced = lines[-1]["seq"] if lines else 0
        self._file = open(os.path.join(self.folder, JOURNAL), "r+b")  # pylint: disable=consider-using-with
        self._file.truncate(kept)
        self._file.seek(kept)
        return (base["document"] if base else None), checkpoint, lines

    def _read_lines(self) -> tuple[list[dict], int]:
        path = os.path.join(self.folder, JOURNAL)
        if not os.path.exists(path):
            with open(path, "wb"):
                pass
        with open(path, "rb") as source:
            raw = source.read()
        lines, kept, start = [], 0, 0
        while True:
            end = raw.find(b"\n", start)
            if end < 0:
                break
            try:
                line = json.loads(raw[start:end])
            except ValueError:
                break
            if not isinstance(line, dict) or line.get("generation") != self.generation or \
                    line.get("seq") != len(lines) + 1:
                break
            lines.append(line)
            start = kept = end + 1
        return lines, kept

    # ---- writing ----------------------------------------------------------------------------

    def append(self, line: dict) -> int:
        """Hand one line to the operating system; returns its number. Call under the service
        lock, then `sync` the number before answering."""
        seq = self.flushed + 1
        data = json.dumps({**line, "generation": self.generation, "seq": seq},
                          separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self._file.write(data + b"\n")
        self._file.flush()
        self.flushed = seq
        return seq

    def sync(self, seq: int) -> None:
        """Return once line `seq` (and every line before it) is on disk."""
        if self.synced >= seq:
            return
        with self._sync_lock:
            if self.synced >= seq:
                return
            target = self.flushed
            os.fsync(self._file.fileno())
            self.synced = max(self.synced, target)

    def rebase(self, document_chunks: list[bytes]) -> None:
        """Make the state document in `document_chunks` the new base and empty the journal.
        Call under the service lock."""
        with self._checkpoint_lock, self._sync_lock:
            generation = self.generation + 1
            write_atomically(self.folder, BASE, [
                b'{"generation":', str(generation).encode(), b',"document":',
                *document_chunks, b"}"])
            self.generation = generation
            self._file.seek(0)
            self._file.truncate(0)
            self._file.flush()
            os.fsync(self._file.fileno())
            self.flushed = self.synced = 0

    def _checkpoint_chunks(self, generation: int, seq: int, payload: bytes) -> list[bytes]:
        return [b'{"generation":', str(generation).encode(), b',"seq":', str(seq).encode(),
                b',"state":', payload, b"}"]

    def checkpoint_in_child(self, seq: int, make_state) -> None:
        """Fork; the child writes the checkpoint of `make_state()` as of line `seq` and exits.
        Call under the service lock, which is held only for the fork itself. A checkpoint is
        an optimisation: if a child fails, a restart replays more journal lines."""
        generation = self.generation
        pid = os.fork()
        if pid == 0:                                      # the child: write and leave
            code = 1
            try:
                os.nice(10)                               # the answering process comes first
                payload = json.dumps(make_state(), separators=(",", ":"),
                                     ensure_ascii=False).encode("utf-8")
                os.fsync(self._file.fileno())             # line `seq` is on disk first
                write_atomically(self.folder, CHECKPOINT,
                                 self._checkpoint_chunks(generation, seq, payload),
                                 temporary_suffix=f".{os.getpid()}.tmp", paced=True)
                code = 0
            finally:
                os._exit(code)                            # pylint: disable=protected-access
        threading.Thread(target=os.waitpid, args=(pid, 0), daemon=True).start()

    def checkpoint(self, generation: int, seq: int, state: dict) -> None:
        """Write `state` (as of line `seq` of `generation`) as the checkpoint, once line `seq`
        itself is on disk: the path for platforms without fork. Meant for a background thread:
        `state` must be objects nothing else changes. A checkpoint of a generation that a reset
        has since replaced is dropped."""
        payload = "".join(BACKGROUND_ENCODER.iterencode(state)).encode("utf-8")
        with self._checkpoint_lock:
            if generation != self.generation:
                return
            self.sync(seq)
            write_atomically(self.folder, CHECKPOINT,
                             self._checkpoint_chunks(generation, seq, payload), paced=True)
