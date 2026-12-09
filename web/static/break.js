/* Broken-pipe experiment front-end.
 *
 * Drives /api/break/* : pick one of the two bundled exporter ELFs, choose
 * direct disconnect or pause-then-disconnect, watch live byte/backlog
 * counters, and read the decoded real termination status.
 */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const PHASE_LABELS = {
    starting: "启动中…",
    reading_line: "正在读取 B07 OK 状态行…",
    line_read: "已读完状态行，等待 64 字节积压…",
    backlog_ready: "积压已就绪（64 字节），可以断开",
    streaming: "导出中，入库端持续读取",
    paused: "入库端已暂停读取",
    disconnecting: "正在断开并回收进程…",
    done: "试验完成",
  };

  const VERDICT_TEXT = {
    sigpipe_terminated: "判定：版本一被 SIGPIPE(13) 信号终止 —— 不是主动退出；shell 显示的 141 = 128 + 13。",
    exit_141: "判定：版本二主动 exit(141) —— wait 状态是正常退出（WIFEXITED, 141）；shell 的 141 与信号无关。",
    signal_terminated: "判定：进程被其他信号终止。",
    exit_code: "判定：进程以非 141 退出码结束。",
    unknown: "判定：未取得终止状态。",
  };

  const FALLBACK_SAMPLES = [
    { id: "sigpipe", binary: "exporter_sigpipe", version: "版本一",
      title: "版本一 · 默认 SIGPIPE，被信号终止", available: true },
    { id: "exit141", binary: "exporter_exit141", version: "版本二",
      title: "版本二 · EPIPE 后主动退出 141", available: true },
  ];

  let sessionId = null;
  let busy = false;
  let pollTimer = null;
  let lastResultAt = null;
  let lastSession = null;

  async function api(method, path, body) {
    const res = await fetch(path, {
      method,
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
    let data = {};
    try { data = await res.json(); } catch (_) { /* empty */ }
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.data = data;
      throw err;
    }
    return data;
  }

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => (
      { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
    ));
  }

  function showError(msg) {
    const el = $("bk-error");
    if (!msg) { el.hidden = true; el.textContent = ""; return; }
    el.hidden = false;
    el.textContent = msg;
  }

  function setBusy(on) {
    busy = on;
    ["bk-btn-start", "bk-btn-pause", "bk-btn-resume", "bk-btn-disconnect",
     "bk-btn-run", "bk-btn-reset"].forEach((id) => { $(id).disabled = on; });
    syncButtonState();
  }

  function selectedVariant() {
    const checked = document.querySelector('input[name="bk-variant"]:checked');
    return checked ? checked.value : "sigpipe";
  }

  function selectedMode() {
    const checked = document.querySelector('input[name="bk-mode"]:checked');
    return checked ? checked.value : "pause";
  }

  function renderSamples(samples) {
    const wrap = $("bk-variants");
    const list = samples && samples.length ? samples : FALLBACK_SAMPLES;
    wrap.innerHTML = list.map((v, i) => {
      const tagClass = v.id === "exit141" ? "exit141" : "sigpipe";
      const checked = i === 0 ? "checked" : "";
      const disabled = v.available === false ? "disabled" : "";
      const unavailable = v.available === false ? "unavailable" : "";
      return `
        <label class="bk-variant ${i === 0 ? "selected" : ""} ${unavailable}" data-variant="${esc(v.id)}">
          <input type="radio" name="bk-variant" value="${esc(v.id)}" ${checked} ${disabled}>
          <span>
            <span class="vk-title">${esc(v.title)}
              <span class="vk-tag ${tagClass}">${v.id === "exit141" ? "主动退出 141" : "SIGPIPE 终止"}</span>
            </span>
            <span class="vk-meta">${esc(v.binary)}${v.source ? " · " + esc(v.source) : ""}${v.available === false ? " · 二进制缺失（先 make）" : ""}</span>
            <span class="vk-desc">${esc(v.summary || v.detail || "")}</span>
          </span>
        </label>`;
    }).join("");
    wrap.querySelectorAll(".bk-variant").forEach((card) => {
      const radio = card.querySelector("input");
      card.addEventListener("click", (ev) => {
        if (ev.target.tagName !== "INPUT" && !radio.disabled) radio.checked = true;
        wrap.querySelectorAll(".bk-variant").forEach((c) => c.classList.remove("selected"));
        card.classList.add("selected");
      });
      radio.addEventListener("change", () => {
        wrap.querySelectorAll(".bk-variant").forEach((c) => c.classList.remove("selected"));
        card.classList.add("selected");
      });
    });
  }

  function setBadge(text, kind) {
    const b = $("bk-overall");
    b.textContent = text;
    b.className = "badge " + kind;
  }

  function renderHistory(history) {
    const tbody = $("bk-history-table").querySelector("tbody");
    if (!history || !history.length) {
      tbody.innerHTML = `<tr class="empty"><td colspan="7">暂无记录</td></tr>`;
      return;
    }
    const rows = history.slice().reverse().map((r) => {
      const p = r.process || {};
      const time = r.at ? new Date(r.at * 1000).toLocaleTimeString() : "—";
      const term = p.termination === "signaled"
        ? `${esc(p.signal_name || "signal")}(${p.signal}) 终止`
        : `主动退出 ${p.exit_code ?? "?"}`;
      const termClass = p.verdict === "sigpipe_terminated" ? "color:#ff9dac"
        : p.verdict === "exit_141" ? "color:#8fe0b8" : "";
      return `<tr>
        <td class="mono muted">${time}</td>
        <td>${esc(r.variant_title || r.variant)}</td>
        <td>${esc(r.mode_label || r.mode)}</td>
        <td class="mono"><b>${r.read_bytes}</b></td>
        <td class="mono"><b style="color:#ff9dac">${r.lost_unread_bytes}</b></td>
        <td style="${termClass}">${term}</td>
        <td class="mono">${p.shell_status ?? "—"}</td>
      </tr>`;
    }).join("");
    tbody.innerHTML = rows;
  }

  function renderEvents(events) {
    const ul = $("bk-events");
    if (!events || !events.length) {
      ul.innerHTML = `<li class="muted">暂无事件</li>`;
      return;
    }
    ul.innerHTML = events.map((ev) => `
      <li>
        <span class="ev-t">+${Number(ev.t || 0).toFixed(2)}s</span>
        <span class="ev-kind k-${esc(ev.kind)}">${esc(ev.kind)}</span>
        <span class="ev-msg">${esc(ev.message)}</span>
      </li>`).join("");
    ul.scrollTop = ul.scrollHeight;
  }

  function renderSession(s) {
    if (!s) { renderEmpty(); return; }
    lastSession = s;
    if (s.id) sessionId = s.id;
    $("bk-session-id").textContent = s.id ? `试验 ${s.id}` : "未开始";

    const counters = s.counters || {};
    const reader = s.reader || {};
    const proc = s.process || {};
    const result = s.result;
    const rp = result ? result.process || {} : {};

    // Badge / phase
    if (s.error && s.lifecycle === "error") {
      setBadge("启动出错", "danger");
    } else if (s.lifecycle === "done" && result) {
      const kind = rp.verdict === "sigpipe_terminated" ? "inflight"
        : rp.verdict === "exit_141" ? "ok" : "idle";
      setBadge(`已断开 · shell $?=${rp.shell_status ?? "?"}`, kind);
    } else if (s.lifecycle === "disconnecting") {
      setBadge("断开中…", "inflight");
    } else if (s.phase === "backlog_ready") {
      setBadge("积压就绪 · 请断开", "inflight");
    } else if (s.phase === "line_read") {
      setBadge("行已读完 · 积压中", "inflight");
    } else if (s.phase === "reading_line" || s.phase === "streaming") {
      setBadge("导出进行中", "held");
    } else if (s.phase === "paused") {
      setBadge("读取已暂停", "inflight");
    } else {
      setBadge(PHASE_LABELS[s.phase] || "运行中", "idle");
    }

    // Metric cards
    $("bk-read-bytes").textContent = counters.read_bytes ?? 0;
    const backlogNow = s.backlog_bytes;
    if (result) {
      $("bk-backlog").textContent = result.backlog_at_disconnect ?? "—";
      $("bk-lost").textContent = result.lost_unread_bytes ?? "—";
      if (lastResultAt !== result.at) {
        lastResultAt = result.at;
        ["bk-read-bytes", "bk-backlog", "bk-lost"].forEach((id) => {
          const el = $(id).closest(".metric-card");
          el.classList.remove("flash");
          void el.offsetWidth;
          el.classList.add("flash");
        });
      }
      $("bk-read-sub").textContent =
        result.read_body_repr ? `正文 ${result.read_body_repr}` : "入库读取线程实际读走的字节";
    } else {
      $("bk-backlog").textContent = backlogNow == null ? "—" : backlogNow;
      $("bk-lost").textContent = "—";
      $("bk-read-sub").textContent = reader.first_line_done && reader.first_line
        ? `已读完状态行 ${esc(JSON.stringify(reader.first_line))}`
        : "入库读取线程实际从管道读走的字节";
    }

    // Process / termination panel
    $("bk-proc-binary").textContent = proc.binary_name || (result ? result.binary : "—");
    $("bk-proc-pid").textContent = proc.pid || "—";
    const rc = result ? rp.returncode : proc.returncode;
    $("bk-proc-rc").textContent = rc == null ? (proc.alive ? "运行中" : "—") : String(rc);
    if (result) {
      $("bk-proc-term").textContent = rp.termination === "signaled"
        ? "信号终止（WIFSIGNALED）"
        : rp.termination === "exited" ? "主动退出（WIFEXITED）" : "—";
      $("bk-proc-code").textContent = rp.termination === "signaled"
        ? `${rp.signal_name} / signal ${rp.signal}`
        : `exit code ${rp.exit_code}`;
      $("bk-shell-status").textContent = rp.shell_status ?? "—";
      const verdict = $("bk-verdict");
      verdict.className = "bk-verdict " + (rp.verdict === "sigpipe_terminated" ? "sigpipe"
        : rp.verdict === "exit_141" ? "exit141"
        : rp.verdict ? "other" : "idle");
      verdict.textContent = VERDICT_TEXT[rp.verdict] || rp.label || "试验完成";
      $("bk-stderr").textContent = rp.stderr ? rp.stderr : "（样例未输出 stderr）";
    } else {
      $("bk-proc-term").textContent = proc.alive ? "进程运行中，尚未终止" : "—";
      $("bk-proc-code").textContent = "—";
      $("bk-shell-status").textContent = "—";
      const verdict = $("bk-verdict");
      verdict.className = "bk-verdict idle";
      verdict.textContent = "完成一次断开后，这里按真实 wait 状态给出判定";
      $("bk-stderr").textContent = "（暂无）";
    }

    // Live pipe / reader panel
    $("bk-inode").textContent = s.pipe_inode != null ? `pipe:[${s.pipe_inode}]` : "—";
    $("bk-reader-state").textContent = !reader.alive
      ? "线程已结束"
      : reader.paused ? "已暂停（不再读取）" : "读取中";
    $("bk-phase").textContent = PHASE_LABELS[s.phase] || s.phase || "—";
    const scale = Math.max(s.backlog_target || 64, backlogNow || 0, 1);
    const pct = Math.max(0, Math.min(100, ((backlogNow || 0) / scale) * 100));
    $("bk-meter-fill").style.width = pct + "%";
    $("bk-meter-read").textContent = counters.read_bytes ?? 0;
    $("bk-meter-backlog").textContent = backlogNow == null ? "—" : backlogNow;
    $("bk-body").textContent = counters.body
      ? counters.body
      : (reader.first_line_done ? reader.first_line || "（空）" : "（尚未读取）");

    renderEvents(s.events);
    syncButtonState(s);
  }

  function renderEmpty() {
    sessionId = null;
    lastSession = null;
    ["bk-read-bytes"].forEach((id) => { $(id).textContent = "0"; });
    $("bk-backlog").textContent = "—";
    $("bk-lost").textContent = "—";
    $("bk-read-sub").textContent = "入库读取线程实际从管道读走的字节";
    $("bk-proc-binary").textContent = "—";
    $("bk-proc-pid").textContent = "—";
    $("bk-proc-rc").textContent = "—";
    $("bk-proc-term").textContent = "—";
    $("bk-proc-code").textContent = "—";
    $("bk-shell-status").textContent = "—";
    const v = $("bk-verdict");
    v.className = "bk-verdict idle";
    v.textContent = "完成一次断开后，这里按真实 wait 状态给出判定";
    $("bk-stderr").textContent = "（暂无）";
    $("bk-inode").textContent = "—";
    $("bk-reader-state").textContent = "—";
    $("bk-phase").textContent = "—";
    $("bk-meter-fill").style.width = "0%";
    $("bk-meter-read").textContent = "0";
    $("bk-meter-backlog").textContent = "0";
    $("bk-body").textContent = "（尚未读取）";
    $("bk-events").innerHTML = `<li class="muted">暂无事件</li>`;
    $("bk-session-id").textContent = "未开始";
    setBadge("未开始", "idle");
    syncButtonState(null);
  }

  function syncButtonState(s) {
    s = s || lastSession;
    const active = s && s.id && s.lifecycle !== "done" && s.lifecycle !== "error";
    const pauseMode = selectedMode() === "pause";
    $("bk-btn-pause").disabled = busy || !active;
    $("bk-btn-resume").disabled = busy || !active || !!(s && s.reader && s.reader.paused && pauseMode && s.reader.first_line_done);
    $("bk-btn-disconnect").disabled = busy || !active;
    $("bk-btn-start").disabled = busy;
    $("bk-btn-run").disabled = busy;
    $("bk-btn-reset").disabled = busy;
  }

  async function refresh() {
    if (!sessionId) return;
    try {
      const data = await api("GET", `/api/break/sessions/${encodeURIComponent(sessionId)}`);
      renderSession(data.session);
      if (data.session.lifecycle === "done" || data.session.lifecycle === "error") {
        stopPolling();
        loadHistory();
      }
    } catch (e) {
      if (e.status === 404) { stopPolling(); renderEmpty(); }
      /* transient */
    }
  }

  function startPolling() {
    stopPolling();
    pollTimer = setInterval(refresh, 700);
  }

  function stopPolling() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  }

  async function loadHistory() {
    try {
      const data = await api("GET", "/api/break/history");
      renderHistory(data.history);
    } catch (_) { /* keep table */ }
  }

  async function loadCatalogAndCurrent() {
    try {
      const data = await api("GET", "/api/break/samples");
      renderSamples(data.samples);
    } catch (_) { renderSamples(FALLBACK_SAMPLES); }
    try {
      const data = await api("GET", "/api/break/sessions");
      renderHistory(data.history);
      if (data.session) {
        renderSession(data.session);
        if (data.session.lifecycle !== "done" && data.session.lifecycle !== "error") {
          startPolling();
        }
      } else {
        renderEmpty();
      }
    } catch (_) {
      renderEmpty();
    }
  }

  async function runAction(fn) {
    if (busy) return;
    setBusy(true);
    showError("");
    try {
      await fn();
    } catch (e) {
      showError(e.message);
      if (e.data && e.data.session) renderSession(e.data.session);
    } finally {
      setBusy(false);
    }
  }

  $("bk-btn-start").addEventListener("click", () => runAction(async () => {
    const data = await api("POST", "/api/break/sessions", {
      variant: selectedVariant(),
      mode: selectedMode(),
    });
    sessionId = data.session.id;
    lastResultAt = null;
    renderSession(data.session);
    startPolling();
  }));

  $("bk-btn-pause").addEventListener("click", () => runAction(async () => {
    if (!sessionId) throw new Error("请先开始导出");
    const data = await api("POST", `/api/break/sessions/${sessionId}/pause`);
    renderSession(data.session);
  }));

  $("bk-btn-resume").addEventListener("click", () => runAction(async () => {
    if (!sessionId) throw new Error("请先开始导出");
    const data = await api("POST", `/api/break/sessions/${sessionId}/resume`);
    renderSession(data.session);
  }));

  $("bk-btn-disconnect").addEventListener("click", () => runAction(async () => {
    if (!sessionId) throw new Error("请先开始导出");
    const data = await api("POST", `/api/break/sessions/${sessionId}/disconnect`);
    renderSession(data.session);
    stopPolling();
    loadHistory();
  }));

  $("bk-btn-run").addEventListener("click", () => runAction(async () => {
    // The one-click reproduction always runs the deterministic pause script:
    // 7 bytes read (B07 OK\n) and exactly 64 bytes backlogged -> 7 / 64.
    const data = await api("POST", "/api/break/run", {
      variant: selectedVariant(),
      mode: "pause",
    });
    sessionId = data.session.id;
    renderSession(data.session);
    stopPolling();
    loadHistory();
  }));

  $("bk-btn-reset").addEventListener("click", () => runAction(async () => {
    if (sessionId) {
      try { await api("DELETE", `/api/break/sessions/${sessionId}`); } catch (_) { /* gone */ }
    }
    sessionId = null;
    lastResultAt = null;
    stopPolling();
    renderEmpty();
    loadHistory();
  }));

  // Re-evaluate button availability when the mode radios change (the resume
  // button is disabled in the scripted pause flow after the line is read).
  document.querySelectorAll('input[name="bk-mode"]').forEach((r) => {
    r.addEventListener("change", () => syncButtonState());
  });

  // ---------------------------------------------------------------- tabs
  const tabButtons = document.querySelectorAll(".tab");
  function activateTab(name, writeHash) {
    tabButtons.forEach((t) => {
      const on = t.dataset.tab === name;
      t.classList.toggle("active", on);
      t.setAttribute("aria-selected", on ? "true" : "false");
    });
    $("view-handoff").hidden = name !== "handoff";
    $("view-break").hidden = name !== "break";
    if (writeHash && window.location.hash !== "#" + name) {
      history.replaceState(null, "", "#" + name);
    }
  }
  tabButtons.forEach((t) => t.addEventListener("click", () => activateTab(t.dataset.tab, true)));
  window.addEventListener("hashchange", () => {
    activateTab(location.hash === "#break" ? "break" : "handoff", false);
  });
  activateTab(location.hash === "#break" ? "break" : "handoff", false);

  loadCatalogAndCurrent();
})();
