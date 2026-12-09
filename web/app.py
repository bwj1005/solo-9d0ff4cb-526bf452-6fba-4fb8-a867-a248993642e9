#!/usr/bin/env python3
"""Pipe hand-off inspector -- web service.

Each inspection session:
  * starts the bundled helper (sample/fd_helper) which listens on a Unix
    domain socket for a descriptor hand-off;
  * on the "release" step creates a pipe, launches the bundled Linux ELF
    sample (sample/report_writer) and lets it write "B07 OK" and pass the
    pipe's write end to the helper with SCM_RIGHTS, then closes its own copy
    and exits;
  * on the "claim" step asks the helper to actually receive the descriptor;
  * on the "close" step asks the helper to close it, so the ingestion end
    (this service) finally reads EOF.

Every step records a *measured* snapshot taken from /proc (which processes
really hold the pipe's write end, which only hold the read end), from the
helper (is a descriptor queued on the hand-off socket?) and from the
ingestion reader thread (what bytes have been read, has EOF been seen?).
"""

import atexit
import fcntl
import json
import os
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import traceback
from collections import deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
STATIC = os.path.join(HERE, "static")
SAMPLE_DIR = os.environ.get("SAMPLE_DIR", os.path.join(ROOT, "sample"))
WRITER_BIN = os.path.join(SAMPLE_DIR, "report_writer")
HELPER_BIN = os.path.join(SAMPLE_DIR, "fd_helper")

# Linux FIONREAD: number of bytes waiting in a pipe/socket receive buffer.
FIONREAD = getattr(fcntl, "FIONREAD", 0x541B)

# The two bundled versions of the spectrometer export ELF sample.  They write
# the same deterministic byte pattern and differ only in how they terminate
# when the ingestion read end is disconnected.
BREAK_VARIANTS = [
    {
        "id": "sigpipe",
        "binary": "exporter_sigpipe",
        "source": "break_exporter.c",
        "version": "版本一",
        "title": "版本一 · 默认 SIGPIPE，被信号终止",
        "expect_termination": "signaled",
        "expect_signal": "SIGPIPE",
        "expect_shell_status": 141,
        "summary": "保持 SIGPIPE 默认处置；入库端断开后，下一次写管道由内核发 "
                   "SIGPIPE(13) 杀死进程。",
        "detail": "wait 状态 WIFSIGNALED，WTERMSIG=13；shell 报告 $? = 128+13 "
                  "= 141。",
    },
    {
        "id": "exit141",
        "binary": "exporter_exit141",
        "source": "break_exporter.c",
        "version": "版本二",
        "title": "版本二 · EPIPE 后主动退出 141",
        "expect_termination": "exited",
        "expect_exit_code": 141,
        "expect_shell_status": 141,
        "summary": "忽略 SIGPIPE，write 收到 EPIPE 后程序自己 return 141。",
        "detail": "wait 状态 WIFEXITED，WEXITSTATUS=141；shell 的 $? 同样是 "
                  "141，但这是主动退出而非信号死亡。",
    },
]
BREAK_VARIANT_BY_ID = {v["id"]: v for v in BREAK_VARIANTS}

BREAK_MODES = {
    "pause": {
        "id": "pause",
        "label": "暂停读取，看到管道积压后再断开",
        "short": "暂停后断开",
        "hint": "入库端按字节读完 B07 OK 一行（7 字节）后挂起；导出程序写入"
                "恰好 64 字节积压并等待口令，断开时实测为 7 / 64。",
    },
    "direct": {
        "id": "direct",
        "label": "导出中直接断开入库",
        "short": "直接断开",
        "hint": "入库端持续读取，值班员随时关闭读端；丢失字节按断开前一刻的 "
                "FIONREAD 管道积压实测。",
    },
}

DEFAULT_BACKLOG_BYTES = 64
DEFAULT_LINE_BYTES = 7  # len("B07 OK\n")


def log(msg):
    print(f"[inspector] {msg}", flush=True)


def parse_pipe_inode(target):
    m = re.match(r"pipe:\[(\d+)\]", target)
    return int(m.group(1)) if m else None


def read_fd_access_mode(pid, fdename):
    """O_ACCMODE bits from /proc/PID/fdinfo/FD ('flags:' is octal)."""
    try:
        with open(f"/proc/{pid}/fdinfo/{fdename}", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("flags:"):
                    flags = int(line.split()[1], 8)
                    return flags & os.O_ACCMODE
    except (OSError, ValueError, IndexError):
        pass
    return None


def proc_comm(pid):
    try:
        with open(f"/proc/{pid}/comm", "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return "?"


def scan_pipe_holders(inode):
    """Find every process fd pointing at this pipe.

    /proc/PID/fd is a symlink to 'pipe:[inode]' for both ends; fdinfo's
    access mode tells the ends apart.  Only write ends count as holders,
    read ends are reported separately and excluded from that list.
    """
    target = f"pipe:[{inode}]"
    write_ends = []
    read_ends = []
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return write_ends, read_ends

    for pid in pids:
        fddir = f"/proc/{pid}/fd"
        try:
            names = os.listdir(fddir)
        except OSError:
            continue
        for name in names:
            try:
                link = os.readlink(f"{fddir}/{name}")
            except OSError:
                continue
            if link != target:
                continue
            mode = read_fd_access_mode(pid, name)
            item = {
                "pid": int(pid),
                "fd": int(name),
                "comm": proc_comm(pid),
                "access": {0: "read", 1: "write", 2: "read+write"}.get(
                    mode, "unknown"
                ),
            }
            if mode in (os.O_WRONLY, os.O_RDWR):
                write_ends.append(item)
            else:
                read_ends.append(item)
    write_ends.sort(key=lambda it: (it["pid"], it["fd"]))
    read_ends.sort(key=lambda it: (it["pid"], it["fd"]))
    return write_ends, read_ends


class HelperError(RuntimeError):
    pass


class PipeSession:
    """One inspection session; owns the helper, pipe, reader thread."""

    STEPS = [
        ("release", "放行并交出写端"),
        ("claim", "辅助进程领取写端"),
        ("close", "关闭持有的写端"),
    ]

    def __init__(self, sid):
        self.id = sid
        # RLock shared between HTTP handlers and the reader thread.  The
        # reader only holds it for a couple of byte-array operations; no
        # handler may hold it while waiting for the reader (see wait_eof).
        self.lock = threading.RLock()
        # Serializes step execution only.  Steps must not take self.lock for
        # their whole duration, or the reader could never publish EOF.
        self.step_lock = threading.Lock()
        self.created = time.time()
        self.tmpdir = tempfile.mkdtemp(prefix="pipe-inspect-")
        self.handoff_sock = os.path.join(self.tmpdir, "handoff.sock")
        self.control_sock = os.path.join(self.tmpdir, "control.sock")
        self.log_path = os.path.join(self.tmpdir, "processes.log")
        self.helper = None
        self.helper_pid = None
        self.helper_alive = False
        self.writer = None
        self.writer_pid = None
        self.writer_exit = None
        self.writer_log = ""
        self.pipe_inode = None
        self.read_fd = None
        self.eof = False
        self.body = bytearray()
        self.reader_thread = None
        self.reader_done = threading.Event()
        self.reader_stop = False
        self.error = None
        self.steps = {
            name: {
                "name": name,
                "label": label,
                "status": "pending",
                "at": None,
                "snapshot": None,
            }
            for name, label in self.STEPS
        }
        self.last_snapshot = None
        self._start_helper()

    # ---------------------------------------------------------------- helper
    def _start_helper(self):
        if not os.path.exists(HELPER_BIN):
            raise RuntimeError(
                f"helper binary missing: {HELPER_BIN} (run make first)"
            )
        self.helper_log = open(self.log_path, "ab", buffering=0)
        self.helper = subprocess.Popen(
            [
                HELPER_BIN,
                "--socket",
                self.handoff_sock,
                "--control",
                self.control_sock,
            ],
            stdout=subprocess.PIPE,
            stderr=self.helper_log,
            close_fds=True,
        )
        self.helper_pid = self.helper.pid
        first = None
        try:
            first = self.helper.stdout.readline()
        except OSError:
            first = b""
        deadline = time.time() + 3
        while time.time() < deadline:
            try:
                line = (first or b"").decode().strip()
                if line.startswith("{"):
                    info = json.loads(line)
                    if info.get("pid"):
                        break
                ping = self.helper_command("PING")
                if ping.get("pong"):
                    break
            except (HelperError, OSError, ValueError):
                pass
            time.sleep(0.05)
        else:
            raise RuntimeError("helper did not become ready")
        self.helper_alive = True

    def helper_command(self, cmd, timeout=2.0):
        if not os.path.exists(self.control_sock):
            raise HelperError("helper control socket missing")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(self.control_sock)
            s.sendall((cmd + "\n").encode())
            chunks = []
            while b"\n" not in b"".join(chunks):
                data = s.recv(4096)
                if not data:
                    break
                chunks.append(data)
            payload = b"".join(chunks).split(b"\n", 1)[0]
            if not payload:
                raise HelperError(f"no reply to {cmd}")
            return json.loads(payload.decode())
        except OSError as exc:
            raise HelperError(str(exc)) from exc
        finally:
            s.close()

    # ----------------------------------------------------------------- pipe
    def _create_pipe_and_writer(self):
        rd, wr = os.pipe()
        self.read_fd = rd
        try:
            inode = parse_pipe_inode(os.readlink(f"/proc/self/fd/{rd}"))
        except OSError as exc:
            os.close(rd)
            os.close(wr)
            raise RuntimeError(f"cannot identify pipe: {exc}") from exc
        self.pipe_inode = inode
        os.set_blocking(rd, False)

        self.writer = subprocess.Popen(
            [
                WRITER_BIN,
                "--pipe-fd",
                str(wr),
                "--socket",
                self.handoff_sock,
            ],
            pass_fds=(wr,),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            close_fds=True,
        )
        self.writer_pid = self.writer.pid
        os.close(wr)  # parent (this service) drops its copy immediately

        self.reader_stop = False
        self.reader_thread = threading.Thread(
            target=self._read_loop, name=f"reader-{self.id}", daemon=True
        )
        self.reader_thread.start()

        try:
            self.writer_exit = self.writer.wait(timeout=8)
        except subprocess.TimeoutExpired:
            self.writer.kill()
            self.writer_exit = self.writer.wait()
            raise RuntimeError("report_writer did not exit in time")
        finally:
            try:
                err = self.writer.stderr.read() if self.writer.stderr else b""
            except OSError:
                err = b""
            self.writer_log = err.decode("utf-8", "replace")[-2000:]
        if self.writer_exit != 0:
            raise RuntimeError(
                f"report_writer exited {self.writer_exit}: {self.writer_log}"
            )

    def _read_loop(self):
        try:
            while not self.reader_stop:
                try:
                    r, _, _ = select.select([self.read_fd], [], [], 0.05)
                except (OSError, ValueError):
                    return
                if not r:
                    continue
                try:
                    data = os.read(self.read_fd, 4096)
                except BlockingIOError:
                    continue
                except OSError:
                    return
                with self.lock:
                    if not data:
                        self.eof = True
                        return
                    self.body.extend(data)
        finally:
            self.reader_done.set()

    # ---------------------------------------------------------------- steps
    def step(self, name):
        with self.step_lock:
            if name == "release":
                return self._step_release()
            if name == "claim":
                return self._step_claim()
            if name == "close":
                return self._step_close()
            raise HelperError(f"unknown step {name}")

    def _require(self, condition, message):
        if not condition:
            raise RuntimeError(message)

    def _record(self, name):
        snap = self.measure()
        entry = self.steps[name]
        entry["status"] = "done"
        entry["at"] = time.time()
        entry["snapshot"] = snap
        self.last_snapshot = snap
        return snap

    def _step_release(self):
        self._require(self.pipe_inode is None, "release already ran")
        self._create_pipe_and_writer()
        # Let the reader settle so the snapshot reflects the bytes actually
        # read from the pipe, not what we assume.
        time.sleep(0.05)
        self._record("release")
        return self.last_snapshot

    def _step_claim(self):
        self._require(self.pipe_inode is not None, "release must run first")
        self._require(
            self.steps["release"]["status"] == "done", "release must run first"
        )
        self._require(
            self.steps["claim"]["status"] != "done", "claim already ran"
        )
        peek = self.helper_command("PEEK")
        if not peek.get("queued"):
            raise RuntimeError(
                "no descriptor waiting on the hand-off socket "
                f"(helper: {peek})"
            )
        reply = self.helper_command("RECV")
        if not reply.get("received"):
            raise RuntimeError(f"helper did not receive the fd: {reply}")
        self._record("claim")
        return self.last_snapshot

    def _step_close(self):
        self._require(
            self.steps["claim"]["status"] == "done", "claim must run first"
        )
        self._require(
            self.steps["close"]["status"] != "done", "close already ran"
        )
        reply = self.helper_command("DRAIN")
        if not reply.get("drained"):
            raise RuntimeError(
                "helper reported no held descriptor to close "
                f"(reply: {reply})"
            )
        # The helper and the reader are different processes, so wait for the
        # reader itself to observe EOF rather than inferring it.
        if not self.reader_done.wait(timeout=3):
            raise RuntimeError("ingestion reader did not observe EOF after close")
        with self.lock:
            if not self.eof:
                raise RuntimeError("ingestion reader stopped without EOF")
        # Let the kernel finish unlinking the last holder before we snapshot
        # the process table.
        for _ in range(50):
            ends, _ = scan_pipe_holders(self.pipe_inode or -1)
            if not ends:
                break
            time.sleep(0.02)
        self._record("close")
        return self.last_snapshot

    def run_all(self, delay=0.15):
        for name, _ in self.STEPS:
            self.step(name)
            if delay:
                time.sleep(delay)
        return self.state()

    # ------------------------------------------------------------- measure
    def measure(self):
        with self.lock:
            body = bytes(self.body)
            eof = self.eof
        write_ends = []
        read_ends = []
        if self.pipe_inode is not None:
            write_ends, read_ends = scan_pipe_holders(self.pipe_inode)

        peek = None
        try:
            peek = self.helper_command("PEEK", timeout=1.0)
        except HelperError as exc:
            peek = {"error": str(exc)}

        writer_alive = bool(self.writer and self.writer.poll() is None)
        queued = bool(peek and peek.get("queued"))

        if eof:
            writer_state = "closed"
        elif write_ends:
            writer_state = "held"
        elif queued:
            writer_state = "in_flight"
        elif writer_alive:
            writer_state = "sender_open"
        elif self.pipe_inode is None:
            writer_state = "not_created"
        else:
            writer_state = "closed_unread"

        return {
            "at": time.time(),
            "pipe_inode": self.pipe_inode,
            "write_holders": write_ends,
            "read_holders_excluded": read_ends,
            "helper": {
                "pid": self.helper_pid,
                "queued": queued,
                "peek": peek,
            },
            "writer": {
                "pid": self.writer_pid,
                "alive": writer_alive,
                "exit_code": self.writer_exit,
            },
            "ingress": {
                "body": body.decode("utf-8", "replace"),
                "body_repr": repr(body.decode("utf-8", "replace")),
                "bytes": len(body),
                "eof": eof,
                "complete": eof,
                "has_complete_line": body.endswith(b"\n"),
            },
            "writer_state": writer_state,
        }

    def state(self):
        with self.lock:
            body = bytes(self.body)
            eof = self.eof
        # `snapshot` is a live measurement for the main panels; `steps`
        # carries the frozen snapshot each step recorded, for review.
        snap = self.measure()
        steps = [dict(self.steps[name]) for name, _ in self.STEPS]
        if eof:
            overall = "complete"
        elif snap["writer_state"] == "in_flight":
            overall = "in_flight"
        elif snap["writer_state"] == "held":
            overall = "held"
        elif self.pipe_inode is None:
            overall = "ready"
        else:
            overall = "waiting"
        return {
            "id": self.id,
            "created": self.created,
            "helper_pid": self.helper_pid,
            "helper_alive": self.helper_alive,
            "pipe_inode": self.pipe_inode,
            "body": body.decode("utf-8", "replace"),
            "bytes": len(body),
            "eof": eof,
            "has_complete_line": body.endswith(b"\n"),
            "ingress_complete": eof,
            "ingress_waiting": not eof,
            "overall": overall,
            "steps": steps,
            "snapshot": snap,
            "error": self.error,
        }

    # ------------------------------------------------------------- cleanup
    def close(self):
        with self.lock:
            self.reader_stop = True
        if self.writer and self.writer.poll() is None:
            self.writer.terminate()
            try:
                self.writer.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.writer.kill()
        if self.helper and self.helper.poll() is None:
            try:
                self.helper_command("QUIT", timeout=1.0)
            except HelperError:
                pass
            try:
                self.helper.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.helper.kill()
                self.helper.wait()
        if self.read_fd is not None:
            try:
                os.close(self.read_fd)
            except OSError:
                pass
            self.read_fd = None
        if self.reader_thread:
            self.reader_thread.join(timeout=0.5)
        try:
            self.helper_log.close()
        except (AttributeError, OSError):
            pass
        try:
            self.helper.stdout.close()
        except (AttributeError, OSError):
            pass
        shutil.rmtree(self.tmpdir, ignore_errors=True)
        self.helper_alive = False


class Manager:
    def __init__(self):
        self.lock = threading.Lock()
        self.current = None
        self.counter = 0

    def create(self):
        with self.lock:
            if self.current:
                self.current.close()
            self.counter += 1
            sid = f"s{self.counter}-{int(time.time())}"
            self.current = PipeSession(sid)
            log(f"session {sid} created (helper pid {self.current.helper_pid})")
            return self.current

    def get(self, sid):
        with self.lock:
            cur = self.current
        if cur is None or (sid and cur.id != sid):
            return None
        return cur

    def delete(self, sid):
        with self.lock:
            if self.current and self.current.id == sid:
                self.current.close()
                self.current = None
                return True
        return False

    def shutdown(self):
        with self.lock:
            if self.current:
                self.current.close()
                self.current = None


MANAGER = Manager()
atexit.register(MANAGER.shutdown)


def break_sample_catalog():
    """Variant metadata plus whether each bundled ELF is actually present."""
    out = []
    for variant in BREAK_VARIANTS:
        path = os.path.join(SAMPLE_DIR, variant["binary"])
        info = dict(variant)
        info["binary_path"] = path
        info["available"] = os.path.exists(path) and os.access(path, os.X_OK)
        out.append(info)
    return out


class BreakSession:
    """One broken-pipe experiment driving one bundled exporter ELF.

    The service itself is the ingestion side: a reader thread drains the pipe
    (or, in the deterministic pause scenario, reads exactly the first
    ``B07 OK\\n`` line and then holds).  At disconnect we measure the bytes
    still sitting in the kernel pipe buffer with FIONREAD -- those are the
    unread bytes the kernel discards when the read end is closed -- then close
    the read end and release the exporter's staging cue, so its next write hits
    the broken pipe.  The exporter's real wait status decides whether it died
    from SIGPIPE or exited with 141 on its own.
    """

    def __init__(self, bid, variant_id, mode, backlog_bytes=DEFAULT_BACKLOG_BYTES):
        if variant_id not in BREAK_VARIANT_BY_ID:
            raise ValueError(f"unknown break variant {variant_id!r}")
        if mode not in BREAK_MODES:
            raise ValueError(f"unknown break mode {mode!r}")
        try:
            backlog_bytes = int(backlog_bytes)
        except (TypeError, ValueError):
            raise ValueError("backlog_bytes must be an integer")
        if not 1 <= backlog_bytes <= 1 << 20:
            raise ValueError("backlog_bytes out of range")

        self.id = bid
        self.variant_id = variant_id
        self.mode = mode
        self.backlog_target = backlog_bytes
        self.variant = BREAK_VARIANT_BY_ID[variant_id]
        self.binary = os.path.join(SAMPLE_DIR, self.variant["binary"])
        if not os.path.exists(self.binary):
            raise RuntimeError(
                f"exporter binary missing: {self.binary} (run `make -C sample` "
                "or use the Docker image)"
            )

        # `lock` guards the accumulated body/counters/result; `io_lock`
        # serializes an actual pipe read against the disconnect measurement
        # and close, so read_bytes + FIONREAD never race.  `action_lock`
        # serializes the high-level pause/disconnect transitions.
        self.lock = threading.RLock()
        self.io_lock = threading.Lock()
        self.action_lock = threading.Lock()

        self.created = time.time()
        self.updated = self.created
        self.events = []
        self.result = None
        self.error = None

        # lifecycle: starting -> running -> (paused) -> disconnecting -> done
        self.lifecycle = "starting"

        self.rd = None
        self.pipe_inode = None
        self.cue_w = None
        self.proc = None
        self.pid = None
        self.reaped_timeout = False

        self.body = bytearray()
        self.read_bytes = 0
        self.first_line = b""
        self.eof = False

        self.stop_event = threading.Event()
        self.reader_paused = threading.Event()
        self.line_event = threading.Event()
        self.reader_done = threading.Event()
        self.reader_thread = None

        self._start()

    # ------------------------------------------------------------- lifecycle
    def add_event(self, kind, message, data=None):
        ev = {
            "t": round(time.time() - self.created, 3),
            "at": time.time(),
            "kind": kind,
            "message": message,
        }
        if data is not None:
            ev["data"] = data
        self.events.append(ev)
        self.updated = time.time()

    def _start(self):
        rd = wr = None
        cr = cw = None
        try:
            rd, wr = os.pipe()
            self.rd = rd
            try:
                inode = parse_pipe_inode(os.readlink(f"/proc/self/fd/{rd}"))
            except OSError:
                inode = None
            self.pipe_inode = inode
            os.set_blocking(rd, False)

            pass_fds = [wr]
            if self.mode == "pause":
                # Cue pipe: the exporter reads one byte/EOF before streaming
                # past the staged backlog.  The service keeps the write end and
                # releases it only at disconnect.
                cr, cw = os.pipe()
                self.cue_w = cw
                pass_fds.append(cr)

            args = [
                self.binary,
                "--pipe-fd",
                str(wr),
                "--backlog-bytes",
                str(self.backlog_target),
            ]
            if self.mode == "pause":
                args += ["--control-fd", str(cr)]

            self.proc = subprocess.Popen(
                args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                pass_fds=tuple(pass_fds),
                close_fds=True,
            )
            self.pid = self.proc.pid

            # The service (ingestion side) drops its write-end copy; the child
            # owns the only write end now.
            os.close(wr)
            wr = None
            if cr is not None:
                os.close(cr)  # child owns the cue read end
                cr = None

            self.add_event(
                "start",
                f"启动 {os.path.basename(self.binary)} pid {self.pid}，"
                f"方式：{BREAK_MODES[self.mode]['label']}",
                {"pid": self.pid, "binary": self.binary, "mode": self.mode},
            )

            self.reader_thread = threading.Thread(
                target=self._reader_main,
                name=f"break-reader-{self.id}",
                daemon=True,
            )
            self.reader_thread.start()
            self.lifecycle = "running"
        except Exception as exc:  # noqa: BLE001
            self.lifecycle = "error"
            self.error = str(exc)
            self.add_event("error", f"启动失败：{exc}")
            if self.proc is not None and self.proc.poll() is None:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=2)
                except OSError:
                    pass
            for fd in (wr, cr):
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            if self.rd is not None:
                try:
                    os.close(self.rd)
                except OSError:
                    pass
                self.rd = None
            if self.cue_w is not None:
                try:
                    os.close(self.cue_w)
                except OSError:
                    pass
                self.cue_w = None
            raise

    # --------------------------------------------------------------- reading
    def _reader_main(self):
        try:
            if self.mode == "pause":
                self._read_first_line_then_hold()
            else:
                self._drain_loop()
        except Exception as exc:  # noqa: BLE001
            log(f"break reader {self.id} crashed: {exc!r}")
        finally:
            self.reader_done.set()

    def _account(self, data):
        with self.lock:
            self.body.extend(data)
            self.read_bytes += len(data)

    def _read_first_line_then_hold(self):
        """Read exactly up to and including the first '\\n', then hold.

        Byte-at-a-time reads guarantee the ingestion count is exactly the
        status line length (7 for "B07 OK\\n") even if the 64-byte backlog
        chunk already arrived in the same kernel buffer.
        """
        line = bytearray()
        while not self.stop_event.is_set():
            try:
                ready, _, _ = select.select([self.rd], [], [], 0.05)
            except (OSError, ValueError):
                return
            if not ready:
                continue
            with self.io_lock:
                if self.stop_event.is_set() or self.rd is None:
                    return
                try:
                    ch = os.read(self.rd, 1)
                except BlockingIOError:
                    continue
                except OSError:
                    return
                if not ch:
                    with self.lock:
                        self.eof = True
                    return
                self._account(ch)
                line.extend(ch)
            if ch == b"\n":
                self.first_line = bytes(line)
                self.line_event.set()
                self.reader_paused.set()  # stop draining; backlog stays put
                self.add_event(
                    "line_read",
                    f"入库端读完状态行 {len(line)} 字节 {bytes(line)!r}，"
                    "读取暂停，后续字节留在管道积压中",
                    {"bytes": len(line), "line": bytes(line).decode("utf-8", "replace")},
                )
                return

    def _drain_loop(self):
        while not self.stop_event.is_set():
            if self.reader_paused.is_set():
                time.sleep(0.02)
                continue
            try:
                ready, _, _ = select.select([self.rd], [], [], 0.05)
            except (OSError, ValueError):
                return
            if not ready:
                continue
            with self.io_lock:
                if self.stop_event.is_set() or self.reader_paused.is_set():
                    continue
                if self.rd is None:
                    return
                try:
                    data = os.read(self.rd, 65536)
                except BlockingIOError:
                    continue
                except OSError:
                    return
                if not data:
                    with self.lock:
                        self.eof = True
                    self.add_event("eof", "入库端读到 EOF")
                    return
                self._account(data)

    def pipe_backlog(self):
        """Bytes currently unread in the pipe kernel buffer (FIONREAD)."""
        if self.rd is None:
            return None
        try:
            packed = fcntl.ioctl(self.rd, FIONREAD, struct.pack("i", 0))
            return struct.unpack("i", packed)[0]
        except OSError:
            return None

    # ------------------------------------------------------------ controls
    def pause_reading(self):
        with self.action_lock:
            if self.lifecycle == "done":
                raise RuntimeError("试验已经结束")
            if self.mode == "pause" and self.line_event.is_set():
                return self.state()
            self.reader_paused.set()
            if self.lifecycle == "running":
                self.lifecycle = "paused"
            self.add_event("pause", "值班员暂停入库端读取，观察管道积压")
            return self.state()

    def resume_reading(self):
        with self.action_lock:
            if self.lifecycle == "done":
                raise RuntimeError("试验已经结束")
            if self.mode == "pause" and self.line_event.is_set():
                raise RuntimeError(
                    "暂停脚本在读到 B07 OK 一行后已按确定性脚本挂起，"
                    "64 字节积压需要保留到断开"
                )
            self.reader_paused.clear()
            if self.lifecycle == "paused":
                self.lifecycle = "running"
            self.add_event("resume", "值班员恢复入库端读取")
            return self.state()

    def disconnect(self):
        """The break: freeze accounting, measure loss, close the read end,
        cue the exporter, then decode its real wait status."""
        with self.action_lock:
            if self.lifecycle == "done" and self.result is not None:
                return self.result
            self.lifecycle = "disconnecting"
            self.add_event("disconnect", "值班员断开入库端（关闭管道读端）")

            # Freeze the reader before measuring so no byte moves between the
            # read count and FIONREAD.
            self.reader_paused.set()
            self.stop_event.set()

            with self.io_lock:
                with self.lock:
                    read_bytes = self.read_bytes
                    body = bytes(self.body)
                backlog = self.pipe_backlog()
                lost = backlog if backlog is not None else 0
                if self.rd is not None:
                    try:
                        os.close(self.rd)
                    except OSError:
                        pass
                    self.rd = None

            self.add_event(
                "measure",
                f"断开前一刻实测：实读 {read_bytes} 字节，管道积压 "
                f"{backlog} 字节 -> 断开丢弃未读 {lost} 字节",
                {"read_bytes": read_bytes, "backlog": backlog, "lost": lost},
            )

            # Release the staged exporter only AFTER the read end is gone, so
            # its next write is the one that hits the broken pipe.
            if self.cue_w is not None:
                try:
                    os.close(self.cue_w)
                except OSError:
                    pass
                self.cue_w = None
                self.add_event("cue", "释放导出程序的等待口令，使其向已断开的管道继续写")

            if self.reader_thread is not None:
                self.reader_done.wait(timeout=2.0)

            proc = self.proc
            stderr_text = ""
            if proc is not None:
                try:
                    _, err = proc.communicate(timeout=8)
                except subprocess.TimeoutExpired:
                    self.reaped_timeout = True
                    self.add_event("timeout", "导出程序 8 秒内未退出，发送 SIGKILL")
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    _, err = proc.communicate()
                if err:
                    stderr_text = err.decode("utf-8", "replace")[-4000:]
                termination = self.decode_termination(proc.returncode)
                self.add_event(
                    "exit",
                    f"导出程序实际终止状态：{termination['label']}",
                    {
                        "returncode": proc.returncode,
                        "termination": termination["termination"],
                        "signal": termination["signal"],
                        "exit_code": termination["exit_code"],
                        "shell_status": termination["shell_status"],
                    },
                )
            else:
                termination = self.decode_termination(None)

            result = {
                "id": self.id,
                "variant": self.variant_id,
                "variant_title": self.variant["title"],
                "binary": os.path.basename(self.binary),
                "mode": self.mode,
                "mode_label": BREAK_MODES[self.mode]["label"],
                "pipe_inode": self.pipe_inode,
                "read_bytes": read_bytes,
                "read_body": body.decode("utf-8", "replace"),
                "read_body_repr": repr(body.decode("utf-8", "replace")),
                "backlog_at_disconnect": backlog,
                "lost_unread_bytes": lost,
                "accounted_bytes": read_bytes + lost,
                "backlog_target": self.backlog_target,
                "process": {
                    "pid": self.pid,
                    "binary_path": self.binary,
                    "returncode": proc.returncode if proc is not None else None,
                    **termination,
                    "stderr": stderr_text,
                    "timed_out": self.reaped_timeout,
                },
                "events": list(self.events),
                "at": time.time(),
            }
            self.result = result
            self.lifecycle = "done"
            BREAK_MANAGER.record(self)
            log(
                f"break session {self.id} done variant={self.variant_id} "
                f"mode={self.mode} read={read_bytes} lost={lost} "
                f"termination={termination['verdict']} "
                f"shell_status={termination['shell_status']}"
            )
            return result

    @staticmethod
    def decode_termination(rc):
        """Decode the real wait result the way the kernel recorded it.

        Popen.returncode is os.waitstatus_to_exitcode(raw_status): negative
        for signal death (-signum), nonnegative for process exit.  We map
        both to what an operator sees in a shell ($? = 128+signum for
        signal death, the exit code otherwise).
        """
        if rc is None:
            return {
                "termination": "unknown",
                "label": "未取得进程终止状态",
                "verdict": "unknown",
                "signal": None,
                "signal_name": None,
                "exit_code": None,
                "shell_status": None,
            }
        if rc < 0:
            sig = -rc
            try:
                sig_name = signal.Signals(sig).name
            except ValueError:
                sig_name = f"SIG{sig}"
            shell_status = 128 + sig
            if sig == signal.SIGPIPE:
                verdict = "sigpipe_terminated"
                label = (
                    f"被 {sig_name}(13) 信号终止：wait 状态 WIFSIGNALED，"
                    f"WTERMSIG={sig}；shell 记作 $?={shell_status}"
                )
            else:
                verdict = "signal_terminated"
                label = (
                    f"被 {sig_name}({sig}) 信号终止：WIFSIGNALED，"
                    f"WTERMSIG={sig}；shell 记作 $?={shell_status}"
                )
            return {
                "termination": "signaled",
                "label": label,
                "verdict": verdict,
                "signal": sig,
                "signal_name": sig_name,
                "exit_code": None,
                "shell_status": shell_status,
            }
        if rc == 141:
            return {
                "termination": "exited",
                "label": "进程主动退出，退出码 141：wait 状态 WIFEXITED，"
                         "WEXITSTATUS=141；shell 的 $?=141（并非信号杀死）",
                "verdict": "exit_141",
                "signal": None,
                "signal_name": None,
                "exit_code": 141,
                "shell_status": 141,
            }
        return {
            "termination": "exited",
            "label": f"进程正常退出，退出码 {rc}（WIFEXITED）",
            "verdict": "exit_code",
            "signal": None,
            "signal_name": None,
            "exit_code": rc,
            "shell_status": rc,
        }

    # ------------------------------------------------------------- snapshot
    def phase(self, backlog):
        if self.lifecycle == "done":
            return "done"
        if self.lifecycle == "disconnecting":
            return "disconnecting"
        if self.mode == "pause":
            if self.line_event.is_set() and backlog is not None \
                    and backlog >= self.backlog_target:
                return "backlog_ready"
            if self.line_event.is_set():
                return "line_read"
            return "reading_line"
        return "paused" if self.reader_paused.is_set() else "streaming"

    def state(self):
        with self.lock:
            body = bytes(self.body)
            read_bytes = self.read_bytes
            eof = self.eof
        backlog = self.pipe_backlog() if self.rd is not None else None
        proc_alive = bool(self.proc and self.proc.poll() is None)
        return {
            "id": self.id,
            "variant": self.variant_id,
            "variant_title": self.variant["title"],
            "mode": self.mode,
            "mode_label": BREAK_MODES[self.mode]["label"],
            "state": self.lifecycle,
            "lifecycle": self.lifecycle,
            "phase": self.phase(backlog),
            "created": self.created,
            "updated": self.updated,
            "pipe_inode": self.pipe_inode,
            "backlog_target": self.backlog_target,
            "reader": {
                "alive": bool(self.reader_thread and self.reader_thread.is_alive()),
                "paused": self.reader_paused.is_set(),
                "first_line_done": self.line_event.is_set(),
                "first_line": self.first_line.decode("utf-8", "replace"),
                "eof": eof,
                "read_bytes": read_bytes,
            },
            "counters": {
                "read_bytes": read_bytes,
                "body": body.decode("utf-8", "replace"),
                "body_repr": repr(body.decode("utf-8", "replace")),
            },
            "backlog_bytes": backlog,
            "process": {
                "pid": self.pid,
                "alive": proc_alive,
                "returncode": self.proc.returncode if self.proc else None,
                "binary_name": os.path.basename(self.binary),
            },
            "result": self.result,
            "events": list(self.events)[-80:],
            "error": self.error,
        }

    # ------------------------------------------------------------- cleanup
    def close(self):
        self.stop_event.set()
        self.reader_paused.set()
        if self.proc is not None and self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=2)
                except OSError:
                    pass
            except OSError:
                pass
        if self.rd is not None:
            try:
                os.close(self.rd)
            except OSError:
                pass
            self.rd = None
        if self.cue_w is not None:
            try:
                os.close(self.cue_w)
            except OSError:
                pass
            self.cue_w = None
        if self.reader_thread is not None:
            self.reader_thread.join(timeout=1.0)


class BreakManager:
    """Keeps the most recent break experiment and a small result history."""

    def __init__(self):
        self.lock = threading.Lock()
        self.current = None
        self.counter = 0
        self.history = deque(maxlen=30)

    def create(self, variant, mode, backlog_bytes=DEFAULT_BACKLOG_BYTES):
        with self.lock:
            if self.current is not None:
                self.current.close()
            self.counter += 1
            bid = f"b{self.counter}-{int(time.time())}"
            sess = BreakSession(bid, variant, mode, backlog_bytes)
            self.current = sess
            log(
                f"break session {bid} created variant={variant} mode={mode} "
                f"pid={sess.pid}"
            )
            return sess

    def get(self, bid):
        with self.lock:
            cur = self.current
        if cur is None or (bid and cur.id != bid):
            return None
        return cur

    def record(self, sess):
        with self.lock:
            if sess.result is not None:
                self.history.append(sess.result)

    def history_list(self):
        with self.lock:
            return list(self.history)

    def delete(self, bid):
        with self.lock:
            if self.current is not None and self.current.id == bid:
                self.current.close()
                self.current = None
                return True
        return False

    def shutdown(self):
        with self.lock:
            if self.current is not None:
                self.current.close()
                self.current = None


BREAK_MANAGER = BreakManager()
atexit.register(BREAK_MANAGER.shutdown)


def run_break_scenario(variant, mode, backlog_bytes=DEFAULT_BACKLOG_BYTES,
                       settle_ms=600):
    """Server-side one-shot choreography used by the 'run' API and the page's
    'one-click reproduce' button.  The pause scenario waits for the exact
    7-byte line read and the 64-byte backlog before disconnecting."""
    sess = BREAK_MANAGER.create(variant, mode, backlog_bytes)
    if mode == "pause":
        deadline = time.time() + 8.0
        while time.time() < deadline:
            st = sess.state()
            if st["phase"] in ("backlog_ready", "done") or st["error"]:
                break
            time.sleep(0.05)
        # The staged writer is blocked on its cue, so the counts are already
        # exact; a short settle lets the reader/accounting publish.
        time.sleep(0.1)
    else:
        time.sleep(max(0.0, settle_ms / 1000.0))
    result = sess.disconnect()
    return sess, result


class Handler(BaseHTTPRequestHandler):
    server_version = "PipeInspector/1.0"

    def log_message(self, fmt, *args):
        log(f"{self.address_string()} {fmt % args}")

    def _send_json(self, obj, status=HTTPStatus.OK):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(data)
        except BrokenPipeError:
            pass

    def _send_file(self, path, content_type):
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(data)
        except BrokenPipeError:
            pass

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return {}
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return {}

    def _path(self):
        return urlparse(self.path).path

    def _session_or_404(self, sid):
        sess = MANAGER.get(sid)
        if sess is None:
            self._send_json({"error": "session not found"}, HTTPStatus.NOT_FOUND)
            return None
        return sess

    def do_GET(self):
        path = self._path()
        if path == "/" or path == "/index.html" or path == "/break" \
                or path == "/break.html":
            self._send_file(
                os.path.join(STATIC, "index.html"),
                "text/html; charset=utf-8",
            )
        elif path == "/static/app.js":
            self._send_file(
                os.path.join(STATIC, "app.js"), "text/javascript; charset=utf-8"
            )
        elif path == "/static/break.js":
            self._send_file(
                os.path.join(STATIC, "break.js"),
                "text/javascript; charset=utf-8",
            )
        elif path == "/static/style.css":
            self._send_file(os.path.join(STATIC, "style.css"), "text/css; charset=utf-8")
        elif path == "/api/health":
            self._send_json({
                "ok": True,
                "break_samples": {
                    v["id"]: os.path.exists(
                        os.path.join(SAMPLE_DIR, v["binary"])
                    )
                    for v in BREAK_VARIANTS
                },
            })
        elif self._is_break_api(path):
            self._break_get(self._break_rest(path))
        elif path == "/api/session":
            with MANAGER.lock:
                sess = MANAGER.current
            self._send_json({"session": sess.state() if sess else None})
        else:
            m = re.match(r"^/api/sessions/([^/]+)$", path)
            if m:
                sess = self._session_or_404(m.group(1))
                if sess:
                    self._send_json({"session": sess.state()})
                return
            self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    # ------------------------------------------------------- break-pipe API
    BREAK_PREFIX_RE = re.compile(
        r"^/api/(?:break|broken-pipe|break-pipe|break_pipe|pipe-break)"
        r"(?P<rest>/.*)?$"
    )

    @classmethod
    def _is_break_api(cls, path):
        return cls.BREAK_PREFIX_RE.match(path) is not None

    @staticmethod
    def _break_rest(path):
        m = Handler.BREAK_PREFIX_RE.match(path)
        return (m.group("rest") or "/") if m else "/"

    def _break_session_or_404(self, bid):
        sess = BREAK_MANAGER.get(bid)
        if sess is None:
            self._send_json(
                {"error": "break session not found"}, HTTPStatus.NOT_FOUND
            )
            return None
        return sess

    def _break_get(self, rest):
        rest = rest.rstrip("/") or "/"
        if rest in ("/", "/samples"):
            self._send_json({
                "samples": break_sample_catalog(),
                "modes": list(BREAK_MODES.values()),
                "defaults": {
                    "backlog_bytes": DEFAULT_BACKLOG_BYTES,
                    "line_bytes": DEFAULT_LINE_BYTES,
                },
            })
            return
        if rest == "/sessions":
            with BREAK_MANAGER.lock:
                cur = BREAK_MANAGER.current
            self._send_json({
                "session": cur.state() if cur else None,
                "history": BREAK_MANAGER.history_list(),
            })
            return
        if rest == "/history":
            self._send_json({"history": BREAK_MANAGER.history_list()})
            return
        m = re.fullmatch(r"/sessions/([^/]+)", rest)
        if m:
            sess = self._break_session_or_404(m.group(1))
            if sess:
                self._send_json({"session": sess.state()})
            return
        self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def _break_post(self, rest):
        rest = rest.rstrip("/") or "/"
        body = self._read_json()

        if rest == "/run":
            variant = body.get("variant", "sigpipe")
            mode = body.get("mode", "pause")
            try:
                sess, result = run_break_scenario(
                    variant,
                    mode,
                    backlog_bytes=body.get("backlog_bytes", DEFAULT_BACKLOG_BYTES),
                    settle_ms=float(body.get("settle_ms", 600)),
                )
            except (ValueError, RuntimeError) as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return
            except Exception as exc:  # noqa: BLE001
                log(traceback.format_exc())
                self._send_json(
                    {"error": f"cannot run break scenario: {exc}"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
                return
            self._send_json({"session": sess.state(), "result": result},
                            HTTPStatus.OK)
            return

        if rest == "/sessions":
            variant = body.get("variant", "sigpipe")
            mode = body.get("mode", "pause")
            try:
                sess = BREAK_MANAGER.create(
                    variant,
                    mode,
                    backlog_bytes=body.get("backlog_bytes",
                                          DEFAULT_BACKLOG_BYTES),
                )
            except ValueError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return
            except Exception as exc:  # noqa: BLE001
                log(traceback.format_exc())
                self._send_json(
                    {"error": f"cannot start break session: {exc}"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
                return
            self._send_json({"session": sess.state()}, HTTPStatus.CREATED)
            return

        m = re.fullmatch(r"/sessions/([^/]+)/(pause|resume|disconnect)", rest)
        if m:
            bid, action = m.group(1), m.group(2)
            sess = self._break_session_or_404(bid)
            if sess is None:
                return
            try:
                if action == "pause":
                    sess.pause_reading()
                elif action == "resume":
                    sess.resume_reading()
                else:
                    sess.disconnect()
            except Exception as exc:  # noqa: BLE001
                log(traceback.format_exc())
                self._send_json(
                    {"error": str(exc), "session": sess.state()},
                    HTTPStatus.CONFLICT,
                )
                return
            self._send_json({"session": sess.state(), "result": sess.result})
            return

        self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def _break_delete(self, rest):
        rest = rest.rstrip("/") or "/"
        m = re.fullmatch(r"/sessions/([^/]+)", rest)
        if not m:
            self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            return
        ok = BREAK_MANAGER.delete(m.group(1))
        if not ok:
            self._send_json({"error": "break session not found"},
                            HTTPStatus.NOT_FOUND)
            return
        self._send_json({"deleted": True})

    def do_POST(self):
        path = self._path()
        if self._is_break_api(path):
            self._break_post(self._break_rest(path))
            return
        if path == "/api/sessions":
            try:
                sess = MANAGER.create()
            except Exception as exc:  # noqa: BLE001
                log(traceback.format_exc())
                self._send_json(
                    {"error": f"cannot start session: {exc}"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
                return
            self._send_json({"session": sess.state()}, HTTPStatus.CREATED)
            return

        m = re.match(r"^/api/sessions/([^/]+)/(steps/(release|claim|close)|run)$", path)
        if not m:
            self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            return
        sess = self._session_or_404(m.group(1))
        if sess is None:
            return
        try:
            if m.group(2) == "run":
                delay = float(self._read_json().get("delay", 0.15))
                sess.run_all(delay=delay)
            else:
                sess.step(m.group(3))
        except Exception as exc:  # noqa: BLE001
            log(traceback.format_exc())
            self._send_json(
                {"error": str(exc), "session": sess.state()},
                HTTPStatus.CONFLICT,
            )
            return
        self._send_json({"session": sess.state()})

    def do_DELETE(self):
        path = self._path()
        if self._is_break_api(path):
            self._break_delete(self._break_rest(path))
            return
        m = re.match(r"^/api/sessions/([^/]+)$", path)
        if not m:
            self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            return
        ok = MANAGER.delete(m.group(1))
        if not ok:
            self._send_json({"error": "session not found"}, HTTPStatus.NOT_FOUND)
            return
        self._send_json({"deleted": True})


def main():
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8080"))
    missing = [
        p for p in (WRITER_BIN, HELPER_BIN,
                    os.path.join(SAMPLE_DIR, "exporter_sigpipe"),
                    os.path.join(SAMPLE_DIR, "exporter_exit141"))
        if not os.path.exists(p)
    ]
    if missing:
        log(
            f"warning: sample binaries missing in {SAMPLE_DIR}: "
            f"{[os.path.basename(p) for p in missing]}; run `make` or use "
            "the Docker image"
        )
    httpd = ThreadingHTTPServer((host, port), Handler)
    log(f"listening on http://{host}:{port}/")

    def stop(signum, frame):
        log("shutting down")
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        httpd.serve_forever(poll_interval=0.2)
    finally:
        httpd.server_close()
        MANAGER.shutdown()


if __name__ == "__main__":
    main()
