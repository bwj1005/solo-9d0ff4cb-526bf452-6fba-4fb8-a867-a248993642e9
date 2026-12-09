#!/usr/bin/env python3
"""End-to-end tests for the broken-pipe experiment (断管试验).

Drives the web service exactly like the page does and asserts the measured
semantics from the task:

  * the two bundled Linux ELF samples exist and are selectable;
  * deterministic pause scenario: the ingestion side reads the
    "B07 OK\\n" line (exactly 7 bytes), the pipe backlog is exactly
    64 bytes, and disconnect reports read=7 / lost=64 for BOTH versions;
  * version ``exporter_sigpipe`` really dies from SIGPIPE (wait status
    signaled, signal 13, Python returncode -13) while a shell reports 141;
  * version ``exporter_exit141`` really exits with code 141 by itself
    (wait status exited, WEXITSTATUS=141) while a shell also reports 141;
  * direct mode and interactive pause/resume behave as measured;
  * the ELFs themselves (independent of the web service) reproduce the
    7/64 accounting and the two termination modes, including a real
    bash pipeline where both surface ``$? == 141``.
"""
import fcntl
import json
import os
import shutil
import signal
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "sample")
APP = os.path.join(ROOT, "web", "app.py")
PORT = int(os.environ.get("TEST_BREAK_PORT", os.environ.get("TEST_PORT", "8132")))
BASE = f"http://127.0.0.1:{PORT}"
FIONREAD = getattr(fcntl, "FIONREAD", 0x541B)

failures = []


def check(name, cond, info=""):
    status = "ok  " if cond else "FAIL"
    print(f"[{status}] {name}" + (f"  ({info})" if info else ""))
    if not cond:
        failures.append(name)


def req(method, path, body=None, raw=False):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(
        BASE + path, data=data, method=method,
        headers={"Content-Type": "application/json"} if data else {},
    )
    with urllib.request.urlopen(r, timeout=15) as resp:
        payload = resp.read()
        return payload if raw else json.loads(payload)


def req_expect_error(method, path, body=None):
    try:
        req(method, path, body)
        return None
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read().decode())
        except Exception:
            return exc.code, {}


def wait_ready():
    for _ in range(60):
        try:
            req("GET", "/api/health")
            return
        except Exception:
            time.sleep(0.1)
    raise SystemExit("web service did not come up")


def fionread(fd):
    packed = fcntl.ioctl(fd, FIONREAD, struct.pack("i", 0))
    return struct.unpack("i", packed)[0]


def classify(rc):
    """Mirror the service's wait-status decoding for independent checks."""
    if rc < 0:
        sig = -rc
        return "signaled", sig, None, 128 + sig
    return "exited", None, rc, rc


def elf_choreography(binary):
    """Drive one ELF directly with a cue pipe, independent of the web app."""
    data_r, data_w = os.pipe()
    cue_r, cue_w = os.pipe()
    proc = subprocess.Popen(
        [binary, "--pipe-fd", str(data_w), "--control-fd", str(cue_r)],
        pass_fds=(data_w, cue_r),
        stderr=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
    )
    os.close(data_w)
    os.close(cue_r)
    try:
        line = b""
        while not line.endswith(b"\n"):
            ch = os.read(data_r, 1)
            if not ch:
                break
            line += ch
        time.sleep(0.15)
        backlog = fionread(data_r)
        os.close(data_r)  # disconnect the ingestion read end
        os.close(cue_w)   # release the staged writer
        rc = proc.wait(timeout=8)
        err = proc.stderr.read().decode("utf-8", "replace")
        kind, sig, code, shell = classify(rc)
        return {
            "line": line, "read_bytes": len(line), "backlog": backlog,
            "lost": backlog, "rc": rc, "kind": kind, "signal": sig,
            "exit_code": code, "shell_status": shell, "stderr": err,
        }
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        for fd in (data_r, cue_w):
            try:
                os.close(fd)
            except OSError:
                pass


def shell_pipeline_status(binary):
    """The operator's exact symptom: exporter -> head closes after 7 bytes."""
    bash = shutil.which("bash")
    if not bash:
        return None
    script = (
        f"set -o pipefail; {binary} --pipe-fd 1 --interval-ms 20 "
        f"2>/dev/null | head -c 7 >/dev/null"
    )
    try:
        r = subprocess.run([bash, "-c", script], timeout=15,
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        return r.returncode
    except subprocess.TimeoutExpired:
        return "timeout"


def assert_pause_result(label, result, variant):
    p = result["process"]
    check(f"{label}: read bytes exactly 7", result["read_bytes"] == 7,
          str(result["read_bytes"]))
    check(f"{label}: backlog measured 64",
          result["backlog_at_disconnect"] == 64,
          str(result["backlog_at_disconnect"]))
    check(f"{label}: lost unread bytes exactly 64",
          result["lost_unread_bytes"] == 64,
          str(result["lost_unread_bytes"]))
    check(f"{label}: read body is B07 OK line",
          result["read_body"] == "B07 OK\n", repr(result["read_body"]))
    check(f"{label}: shell-visible status is 141",
          p["shell_status"] == 141, str(p["shell_status"]))
    if variant == "sigpipe":
        check(f"{label}: terminated by signal",
              p["termination"] == "signaled", str(p["termination"]))
        check(f"{label}: signal is SIGPIPE(13)",
              p["signal"] == signal.SIGPIPE and p["signal_name"] == "SIGPIPE",
              f"{p['signal']} {p['signal_name']}")
        check(f"{label}: Popen returncode is -13", p["returncode"] == -13,
              str(p["returncode"]))
        check(f"{label}: no exit code", p["exit_code"] is None,
              str(p["exit_code"]))
        check(f"{label}: verdict is sigpipe_terminated",
              p["verdict"] == "sigpipe_terminated", p["verdict"])
    else:
        check(f"{label}: terminated by exit",
              p["termination"] == "exited", str(p["termination"]))
        check(f"{label}: active exit code is 141",
              p["exit_code"] == 141 and p["returncode"] == 141,
              f"exit={p['exit_code']} rc={p['returncode']}")
        check(f"{label}: no signal", p["signal"] is None, str(p["signal"]))
        check(f"{label}: verdict is exit_141",
              p["verdict"] == "exit_141", p["verdict"])
        check(f"{label}: stderr records EPIPE then exit 141",
              "Broken pipe" in p["stderr"] and "141" in p["stderr"],
              p["stderr"].strip().splitlines()[-2:])
    kinds = [e["kind"] for e in result.get("events", [])]
    check(f"{label}: timeline records line_read/measure/exit",
          "line_read" in kinds and "measure" in kinds and "exit" in kinds,
          str(kinds))


def main():
    subprocess.run(["make", "-s", "all"], cwd=SAMPLE, check=True)
    proc = subprocess.Popen(
        [sys.executable, APP], env=dict(os.environ, PORT=str(PORT)),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        wait_ready()

        # -- catalog & static page ------------------------------------------
        cat = req("GET", "/api/break/samples")
        ids = [s["id"] for s in cat["samples"]]
        check("catalog lists both exporter versions",
              ids == ["sigpipe", "exit141"], str(ids))
        for s in cat["samples"]:
            check(f"sample {s['id']} ELF is available", s["available"] is True,
                  s.get("binary_path", ""))
        check("catalog documents 7-byte line / 64 backlog default",
              cat["defaults"]["line_bytes"] == 7
              and cat["defaults"]["backlog_bytes"] == 64, str(cat["defaults"]))

        html = req("GET", "/", raw=True).decode("utf-8", "replace")
        check("page contains the broken-pipe section", "断管试验" in html)
        check("page loads break.js", "/static/break.js" in html)
        check("page names both ELF samples",
              "exporter_sigpipe" in html and "exporter_exit141" in html)
        check("page states the 7 / 64 acceptance",
              "7" in html and "64" in html and "B07 OK" in html)
        bj = req("GET", "/static/break.js", raw=True).decode("utf-8", "replace")
        check("break.js drives the break API", "/api/break" in bj
              and "bk-btn-disconnect" in bj)
        check("alias prefix /api/broken-pipe/samples works",
              req("GET", "/api/broken-pipe/samples")["samples"] is not None)

        # -- one-shot deterministic pause scenario, both versions -----------
        for variant in ("sigpipe", "exit141"):
            d = req("POST", "/api/break/run",
                    {"variant": variant, "mode": "pause"})
            check(f"run/pause/{variant}: session done",
                  d["session"]["lifecycle"] == "done"
                  and d["session"]["phase"] == "done",
                  f"{d['session']['lifecycle']}/{d['session']['phase']}")
            assert_pause_result(f"run/pause/{variant}", d["result"], variant)

        # -- interactive step-by-step pause flow -----------------------------
        d = req("POST", "/api/break/sessions",
                {"variant": "sigpipe", "mode": "pause"})
        sid = d["session"]["id"]
        check("interactive session created", bool(sid), sid)
        ready = None
        for _ in range(60):
            s = req("GET", f"/api/break/sessions/{sid}")["session"]
            if s["phase"] == "backlog_ready":
                ready = s
                break
            time.sleep(0.1)
        check("interactive pause reaches backlog_ready", ready is not None,
              str(None if ready is None else ready["phase"]))
        if ready:
            check("interactive: live read count is 7",
                  ready["counters"]["read_bytes"] == 7,
                  str(ready["counters"]["read_bytes"]))
            check("interactive: live backlog is 64",
                  ready["backlog_bytes"] == 64, str(ready["backlog_bytes"]))
            check("interactive: first line recorded",
                  ready["reader"]["first_line"] == "B07 OK\n",
                  repr(ready["reader"]["first_line"]))
        code, body = req_expect_error(
            "POST", f"/api/break/sessions/{sid}/resume")
        check("scripted pause flow forbids resume (409)", code == 409, str(code))
        d = req("POST", f"/api/break/sessions/{sid}/pause")
        check("pause endpoint is idempotent after line hold",
              d["session"]["lifecycle"] in ("running", "paused"),
              d["session"]["lifecycle"])
        d = req("POST", f"/api/break/sessions/{sid}/disconnect")
        assert_pause_result("interactive/pause/sigpipe", d["result"], "sigpipe")
        again = req("GET", f"/api/break/sessions/{sid}")["session"]
        check("GET after disconnect keeps the result",
              again["result"] is not None
              and again["result"]["lost_unread_bytes"] == 64)

        # -- direct mode: continuous reader, break mid-stream --------------
        for variant in ("sigpipe", "exit141"):
            d = req("POST", "/api/break/run",
                    {"variant": variant, "mode": "direct", "settle_ms": 450})
            r = d["result"]
            p = r["process"]
            check(f"direct/{variant}: at least the 7-byte line was read",
                  r["read_bytes"] >= 7, str(r["read_bytes"]))
            check(f"direct/{variant}: loss equals measured backlog",
                  r["lost_unread_bytes"] == r["backlog_at_disconnect"]
                  and r["lost_unread_bytes"] >= 0,
                  f"lost={r['lost_unread_bytes']} backlog={r['backlog_at_disconnect']}")
            check(f"direct/{variant}: shell status 141",
                  p["shell_status"] == 141, str(p["shell_status"]))
            if variant == "sigpipe":
                check(f"direct/{variant}: SIGPIPE signal death",
                      p["termination"] == "signaled" and p["signal"] == 13
                      and p["returncode"] == -13, str(p))
            else:
                check(f"direct/{variant}: active exit 141",
                      p["termination"] == "exited" and p["exit_code"] == 141
                      and p["returncode"] == 141, str(p))

        # -- interactive direct pause/resume actually freezes/drains ---------
        d = req("POST", "/api/break/sessions",
                {"variant": "exit141", "mode": "direct"})
        dsid = d["session"]["id"]
        for _ in range(50):
            s = req("GET", f"/api/break/sessions/{dsid}")["session"]
            if s["counters"]["read_bytes"] >= 64:
                break
            time.sleep(0.05)
        req("POST", f"/api/break/sessions/{dsid}/pause")
        time.sleep(0.25)
        frozen1 = req("GET", f"/api/break/sessions/{dsid}")["session"]["counters"]["read_bytes"]
        time.sleep(0.35)
        frozen2 = req("GET", f"/api/break/sessions/{dsid}")["session"]["counters"]["read_bytes"]
        check("direct pause freezes the read byte count", frozen1 == frozen2,
              f"{frozen1} -> {frozen2}")
        req("POST", f"/api/break/sessions/{dsid}/resume")
        time.sleep(0.35)
        resumed = req("GET", f"/api/break/sessions/{dsid}")["session"]["counters"]["read_bytes"]
        check("direct resume drains more bytes", resumed > frozen2,
              f"{frozen2} -> {resumed}")
        d = req("POST", f"/api/break/sessions/{dsid}/disconnect")
        check("direct interactive disconnect classifies exit141",
              d["result"]["process"]["verdict"] == "exit_141",
              d["result"]["process"].get("verdict", ""))

        # -- history & guards ----------------------------------------------
        hist = req("GET", "/api/break/history")["history"]
        check("history retains completed runs", len(hist) >= 6, str(len(hist)))
        pause_pairs = [(h["variant"], h["read_bytes"], h["lost_unread_bytes"])
                       for h in hist if h["mode"] == "pause"]
        check("history has exact 7/64 pause records for both variants",
              ("sigpipe", 7, 64) in pause_pairs
              and ("exit141", 7, 64) in pause_pairs, str(pause_pairs))

        code, _ = req_expect_error("GET", "/api/break/sessions/does-not-exist")
        check("unknown break session GET -> 404", code == 404, str(code))
        code, _ = req_expect_error(
            "POST", "/api/break/sessions/does-not-exist/disconnect")
        check("unknown break session disconnect -> 404", code == 404, str(code))
        code, _ = req_expect_error(
            "DELETE", "/api/break/sessions/does-not-exist")
        check("unknown break session DELETE -> 404", code == 404, str(code))
        code, _ = req_expect_error("POST", "/api/break/sessions",
                                   {"variant": "bogus", "mode": "pause"})
        check("unknown variant -> 400", code == 400, str(code))
        code, _ = req_expect_error("POST", "/api/break/sessions",
                                   {"variant": "sigpipe", "mode": "bogus"})
        check("unknown mode -> 400", code == 400, str(code))
        deleted = req("DELETE", f"/api/break/sessions/{dsid}")
        check("delete current break session works",
              deleted.get("deleted") is True, str(deleted))
        code, _ = req_expect_error("GET", f"/api/break/sessions/{dsid}")
        check("deleted session no longer resolves -> 404", code == 404, str(code))

        # -- independent ELF-level verification (no web service) ------------
        for variant, binary, expect in (
            ("sigpipe", os.path.join(SAMPLE, "exporter_sigpipe"), "signaled"),
            ("exit141", os.path.join(SAMPLE, "exporter_exit141"), "exited"),
        ):
            info = elf_choreography(binary)
            check(f"elf-direct/{variant}: read 7 / backlog 64 / lost 64",
                  info["read_bytes"] == 7 and info["backlog"] == 64
                  and info["lost"] == 64 and info["line"] == b"B07 OK\n",
                  str({k: info[k] for k in ("read_bytes", "backlog", "lost", "line")}))
            check(f"elf-direct/{variant}: wait classification {expect}",
                  info["kind"] == expect, f"rc={info['rc']} kind={info['kind']}")
            if variant == "sigpipe":
                check(f"elf-direct/{variant}: SIGPIPE 13 / shell 141",
                      info["signal"] == 13 and info["shell_status"] == 141
                      and info["rc"] == -13, str(info))
            else:
                check(f"elf-direct/{variant}: exit 141 / shell 141",
                      info["exit_code"] == 141 and info["shell_status"] == 141
                      and info["rc"] == 141, str(info))
            shell_rc = shell_pipeline_status(binary)
            check(f"shell-pipeline/{variant}: bash reports $?=141",
                  shell_rc == 141, str(shell_rc))

        print()
        if failures:
            print(f"{len(failures)} check(s) failed: {failures}")
            return 1
        print("all break-pipe checks passed")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_break_pipe_e2e():
    """Pytest entry point (the script is also runnable directly)."""
    assert main() == 0, f"break-pipe checks failed: {failures}"


if __name__ == "__main__":
    sys.exit(main())
