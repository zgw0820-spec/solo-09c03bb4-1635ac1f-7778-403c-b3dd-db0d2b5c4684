"use strict";

const $ = (sel) => document.querySelector(sel);

function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function fmtNumber(value) {
  if (value === null || value === undefined) return "—";
  if (typeof value === "number") return value.toLocaleString("en-US");
  return esc(value);
}

async function api(path, options) {
  const response = await fetch(path, options);
  const body = await response.json().catch(() => ({ _error: "bad JSON" }));
  if (!response.ok || body._error) {
    throw new Error(body._error || `HTTP ${response.status}`);
  }
  return body;
}

function setResult(selector, text, ok) {
  const el = $(selector);
  el.textContent = text;
  el.className = "result " + (ok ? "ok" : "err");
}

/* ------------------------------------------------------------------ relay */
function renderRelay(relay) {
  const kv = $("#relay-kv");
  if (relay._error) {
    $("#relay-listen").textContent = "";
    kv.innerHTML = `<div><label>状态</label><b class="warn">不可达</b></div>`;
    $("#relay-templates").innerHTML = `<tr><td class="empty">${esc(relay._error)}</td></tr>`;
    $("#relay-v9-templates").innerHTML = `<tr><td class="empty">${esc(relay._error)}</td></tr>`;
    $("#relay-egress").innerHTML = `<tr><td class="empty">${esc(relay._error)}</td></tr>`;
    return;
  }
  $("#relay-listen").textContent = relay.listen || "";
  const tr = relay.transport || {};
  const v9 = relay.v9 || {};
  const attached = relay.new_attached;
  kv.innerHTML = `
    <div><label>新端接入</label><b class="${attached ? "ok" : "warn"}">${attached ? "已接入" : "未接入"}</b></div>
    <div><label>收到的数据报</label><b>${fmtNumber(tr.datagrams_received)}</b></div>
    <div><label>转发的报文</label><b>${fmtNumber(tr.messages_forwarded)}</b></div>
    <div><label>v9 报文 / 转换记录</label><b>${fmtNumber(v9.packets)} / ${fmtNumber(v9.records_converted)}</b></div>
    <div><label>来源数</label><b>${fmtNumber((relay.counters || {}).exporters)}</b></div>
    <div><label>IPFIX 模板 / v9 模板</label><b>${fmtNumber((relay.counters || {}).templates)} / ${fmtNumber(v9.templates)}</b></div>
    <div><label>v9 不支持模板</label><b class="${v9.unsupported ? "warn" : ""}">${fmtNumber(v9.unsupported)}</b></div>
    <div><label>丢弃</label><b class="${relay.total_drops ? "warn" : ""}">${fmtNumber(relay.total_drops)}</b></div>
    <div><label>旧端</label><b>${esc(relay.old_target)}</b></div>
    <div><label>新端</label><b>${esc(relay.new_target)}</b></div>`;

  const egress = relay.egress || [];
  $("#relay-egress").innerHTML = egress.length
    ? `<tr><th>出口端口</th><th>协议</th><th>来源（交换机）</th></tr>` +
      egress.map((e) => `<tr>
        <td class="num">${e.egress_port}</td>
        <td>${protocolBadge(e.protocol)}</td>
        <td>${esc(e.source)}</td>
      </tr>`).join("")
    : `<tr><td class="empty">尚无出方向流量</td></tr>`;

  const templates = relay.templates || [];
  const rows = templates.map((t) => {
    const chips = t.fields.map((f) => `<span class="field-chip">${esc(f.name)}/${f.length}</span>`).join("");
    return `<tr>
      <td>${esc(t.source)}</td>
      <td class="num">${t.observation_domain_id}</td>
      <td class="num">${t.template_id}</td>
      <td class="num">${t.record_length ?? "变长"}</td>
      <td>${chips}</td>
    </tr>`;
  });
  $("#relay-templates").innerHTML = templates.length
    ? `<tr><th>来源</th><th class="num">观测域</th><th class="num">模板号</th><th class="num">记录长度</th><th>字段顺序</th></tr>${rows.join("")}`
    : `<tr><td class="empty">中继尚无 IPFIX 模板缓存</td></tr>`;

  const v9templates = relay.v9_templates || [];
  const v9rows = v9templates.map((t) => {
    const chips = t.fields.map((f) => `<span class="field-chip">${esc(f.name)}/${f.length}</span>`).join("");
    const state = t.supported
      ? `<span class="badge ok">支持 · 转换转发</span>`
      : `<span class="badge bad">不支持 · 停发</span>`;
    return `<tr>
      <td>${esc(t.source)}</td>
      <td class="num">${t.source_id}</td>
      <td class="num">${t.template_id}</td>
      <td>${state}${t.reason ? `<br><span class="reason">${esc(t.reason)}</span>` : ""}</td>
      <td>${chips}</td>
    </tr>`;
  });
  $("#relay-v9-templates").innerHTML = v9templates.length
    ? `<tr><th>来源</th><th class="num">源 ID</th><th class="num">模板号</th><th>状态 / 原因</th><th>字段顺序</th></tr>${v9rows.join("")}`
    : `<tr><td class="empty">中继尚无 v9 模板缓存</td></tr>`;
}

function protocolBadge(protocol) {
  return protocol === "v9"
    ? `<span class="badge warn">v9 → IPFIX 转换</span>`
    : `<span class="badge ok">原生 IPFIX</span>`;
}

function renderDrops(table, drops, scope) {
  if (!drops || !drops.length) {
    table.innerHTML = `<tr><td class="empty">无</td></tr>`;
    return;
  }
  const rows = drops
    .slice()
    .reverse()
    .map((d) => {
      const source = scope === "relay" ? d.source : d.source;
      return `<tr>
        <td>${esc(source)}</td>
        <td>${esc(d.reason)}</td>
        <td class="num">${d.observation_domain_id ?? "—"}</td>
        <td class="num">${d.template_id ?? "—"}</td>
        <td>${esc(d.detail || "")}</td>
      </tr>`;
    });
  table.innerHTML = `<tr><th>来源</th><th>原因</th><th class="num">观测域</th><th class="num">模板号</th><th>说明</th></tr>${rows.join("")}`;
}

/* ---------------------------------------------------------------- switches */
function renderSwitch(sw, key) {
  if (sw._error) {
    return `<div class="switch-card"><h3>交换机 ${key.toUpperCase()}</h3><p class="empty">${esc(sw._error)}</p></div>`;
  }
  const chips = sw.fields.map((f) => `<span class="field-chip">${esc(f.name)}/${f.length}</span>`).join(" ");
  const v9 = sw.v9 || { fields: [] };
  const v9chips = v9.fields.map((f) => `<span class="field-chip">${esc(f.name)}/${f.length}</span>`).join(" ");
  return `<div class="switch-card">
    <h3>${esc(sw.label)}</h3>
    <div class="flow-list">
      观测域 <b>${sw.observation_domain_id}</b> · 模板 <b>${sw.template_id}</b> · 目标 <b>${esc(String(sw.relay))}</b><br>
      已发模板 ${fmtNumber(sw.templates_sent)} · 数据报文 ${fmtNumber(sw.data_messages_sent)} · 记录 ${fmtNumber(sw.records_sent)} · 缺模板报文 ${fmtNumber(sw.missing_template_messages_sent)}
    </div>
    <div class="flow-list">${chips}</div>
    <div class="flow-list">
      v9 源 ID <b>${v9.source_id}</b> · 模板 <b>${v9.template_id}</b>（与 IPFIX 同号、字段顺序不同）<br>
      已发 v9 模板 ${fmtNumber(sw.v9_templates_sent)} · 不支持模板 ${fmtNumber(sw.v9_unsupported_templates_sent)} · v9 数据报文 ${fmtNumber(sw.v9_data_packets_sent)} · v9 记录 ${fmtNumber(sw.v9_records_sent)} · 回绕报文 ${fmtNumber(sw.v9_wraparound_packets_sent)}
    </div>
    <div class="flow-list">${v9chips}</div>
    <div class="buttons">
      <button class="small" data-send="template" data-switch="${key}">试发模板</button>
      <button class="small primary" data-send="data" data-switch="${key}">试发流记录 (3)</button>
      <button class="small" data-send="data10" data-switch="${key}">试发流记录 (10)</button>
      <button class="small danger" data-send="unknown" data-switch="${key}">试发缺模板数据</button>
    </div>
    <div class="buttons" style="margin-top:6px">
      <button class="small" data-send="v9template" data-switch="${key}">试发 v9 模板</button>
      <button class="small primary" data-send="v9data" data-switch="${key}">试发 v9 数据 (3)</button>
      <button class="small primary" data-send="mixed" data-switch="${key}">v9/IPFIX 交错试发</button>
      <button class="small" data-send="v9wrap" data-switch="${key}">试发 v9 回绕流</button>
      <button class="small danger" data-send="v9unsupported" data-switch="${key}">改发不支持的 v9 模板</button>
    </div>
  </div>`;
}

/* ---------------------------------------------------------------- analyzers */
let egressByPort = {};

function streamLabel(stream) {
  const mapping = egressByPort[stream.peer_port];
  if (!mapping) return `<span class="badge">路径未知</span>`;
  return `${protocolBadge(mapping.protocol)} <span class="badge">来自 ${esc(mapping.source)}</span>`;
}

function fmtField(field) {
  if (
    (field.name === "flowStartMilliseconds" || field.name === "flowEndMilliseconds") &&
    typeof field.value === "number"
  ) {
    const ms = String(field.value % 1000).padStart(3, "0");
    return `${field.name}=${field.display} (${new Date(field.value).toLocaleTimeString("zh-CN")}.${ms})`;
  }
  return `${field.name}=${field.display}`;
}

function renderAnalyzerSide(side, data, attached) {
  const meta = $(`#${side}-meta`);
  const body = $(`#${side}-body`);
  if (data._error) {
    meta.textContent = "";
    body.innerHTML = `<p class="empty">${esc(data._error)}</p>`;
    return;
  }
  meta.textContent = `UDP 收报 · ${data.total_drops} 丢弃`;
  const streams = data.streams || [];
  if (!streams.length) {
    body.innerHTML = `<p class="empty">${side === "new" ? "尚未收到任何报文（接入后送达中继的流记录才会到这里）" : "尚未收到任何报文"}</p>`;
    return;
  }

  const blocks = streams.map((stream) => {
    const aggs = stream.aggregates || [];
    const aggRows = aggs.map((a) => `<tr>
      <td class="num">${a.template_id}</td>
      <td>${esc(a.source ?? "—")}</td>
      <td>${esc(a.destination ?? "—")}</td>
      <td class="num">${a.source_port ?? "—"} → ${a.destination_port ?? "—"}</td>
      <td class="num">${fmtNumber(a.octets)}</td>
      <td class="num">${fmtNumber(a.packets)}</td>
      <td class="num">${a.flows}</td>
    </tr>`);
    const recent = (stream.recent_flows || [])
      .slice()
      .reverse()
      .map((r) => {
        const src = r.source_ipv4 || "—";
        const dst = r.destination_ipv4 || "—";
        const fields = r.fields.map((f) => fmtField(f)).join(", ");
        return `<div class="flow-line">t${r.template_id} · ${esc(src)} → ${esc(dst)} · 字节 ${fmtNumber(r.octets)} · 包 ${fmtNumber(r.packets)}</div>
          <div class="flow-line">${esc(fields)}</div>`;
      });
    return `<div class="switch-card">
      <h3>来源 ${esc(stream.peer)} ${streamLabel(stream)}</h3>
      <div class="recent">数据报 ${fmtNumber(stream.datagrams)} · 报文 ${fmtNumber(stream.messages)} · 数据记录 ${fmtNumber(stream.records)} · 丢弃 ${fmtNumber(stream.drops)} · 最近 ${stream.last_seen ? new Date(stream.last_seen * 1000).toLocaleTimeString("zh-CN") : "—"}</div>
      <div class="table-wrap"><table class="agg-table">
        <tr><th class="num">模板</th><th>源 IPv4</th><th>目的 IPv4</th><th class="num">端口</th><th class="num">字节</th><th class="num">包</th><th class="num">流数</th></tr>
        ${aggRows.join("") || `<tr><td colspan="7" class="empty">无聚合</td></tr>`}
      </table></div>
      <div class="recent" style="margin-top:8px">${recent.slice(0, 4).join("") || ""}</div>
    </div>`;
  });
  body.innerHTML = blocks.join("");
}

function compareSummary(state) {
  const old = state.old;
  const newOne = state.new;
  const relay = state.relay;
  const banner = $("#compare-banner");
  if (old._error || newOne._error || relay._error) {
    banner.className = "compare-banner bad";
    banner.textContent = "部分服务不可达，无法核对。";
    return;
  }
  const oldStreams = old.streams || [];
  const newStreams = newOne.streams || [];
  const oldRecords = oldStreams.reduce((sum, s) => sum + (s.records || 0), 0);
  const newRecords = newStreams.reduce((sum, s) => sum + (s.records || 0), 0);
  const oldAggs = oldStreams.flatMap((s) => s.aggregates || []);
  const newAggs = newStreams.flatMap((s) => s.aggregates || []);
  const attached = relay.new_attached;

  const oldSet = new Set(oldAggs.map((a) => `${a.source}|${a.destination}|${a.octets}|${a.packets}`));
  const overlap = newAggs.filter((a) => oldSet.has(`${a.source}|${a.destination}|${a.octets}|${a.packets}`)).length;

  const parts = [
    `旧端解出 ${oldAggs.length} 个聚合 / ${oldRecords} 条记录`,
    `新端解出 ${newAggs.length} 个聚合 / ${newRecords} 条记录`,
  ];
  let cls = "ok";
  let verdict;
  if (!attached) {
    verdict = "新端未接入：中继只发给旧端。";
    cls = "warn";
  } else if (newRecords === 0) {
    verdict = "新端已接入但尚未收到流记录——先让交换机试发数据。";
    cls = "warn";
  } else if (newAggs.length && overlap === newAggs.length) {
    verdict = "新端收到的每条流在旧端都有同源同目的同字节数的对应记录，模板解读一致。";
  } else {
    verdict = `新端 ${newAggs.length} 个聚合中仅 ${overlap} 个能在旧端找到同字节数的对应记录，请核查模板/字段顺序。`;
    cls = "warn";
  }
  banner.className = `compare-banner ${cls}`;
  banner.innerHTML = `${esc(parts.join("；"))}。${esc(verdict)}`;
}

/* ------------------------------------------------------------------ render */
function render(state) {
  renderRelay(state.relay || {});
  egressByPort = {};
  for (const e of (state.relay || {}).egress || []) {
    egressByPort[e.egress_port] = e;
  }
  $("#switches").innerHTML = renderSwitch(state.switch_a || {}, "a") + renderSwitch(state.switch_b || {}, "b");
  renderAnalyzerSide("old", state.old || {}, state.relay?.new_attached);
  renderAnalyzerSide("new", state.new || {}, state.relay?.new_attached);
  renderDrops($("#relay-drops"), (state.relay || {}).drops, "relay");
  renderDrops($("#old-drops"), (state.old || {}).drops, "analyzer");
  renderDrops($("#new-drops"), (state.new || {}).drops, "analyzer");
  compareSummary(state);
  for (const [key, value] of Object.entries(state.services || {})) {
    const node = document.getElementById(`svc-${key.replace("_", "-")}`);
    if (node) node.textContent = value;
  }
}

let busy = false;
async function refresh() {
  if (busy) return;
  busy = true;
  try {
    const state = await api("/api/state");
    render(state);
    $("#banner").className = "banner ok";
    $("#banner").textContent = "状态已更新";
  } catch (err) {
    $("#banner").className = "banner err";
    $("#banner").textContent = `刷新失败：${err.message}`;
  } finally {
    busy = false;
  }
}

async function action(path, okText, button, fetchOptions) {
  if (button) button.disabled = true;
  try {
    const body = await api(path, fetchOptions || { method: "POST" });
    setResult("#relay-result", okText(body), true);
  } catch (err) {
    setResult("#relay-result", err.message, false);
  } finally {
    if (button) button.disabled = false;
    setTimeout(refresh, 350);
  }
}

document.addEventListener("click", (event) => {
  const target = event.target.closest("button");
  if (!target) return;
  if (target.id === "refresh") return refresh();
  if (target.id === "attach") {
    return action("/api/relay/attach", (b) => b.already ? "新端已处于接入状态" : `新端已接入，回放模板 ${b.replayed} 条`, target);
  }
  if (target.id === "replay") {
    return action("/api/relay/replay", (b) => b.new_attached ? `已再次回放模板 ${b.replayed} 条到新端` : "新端未接入，模板回放不会送达新端", target);
  }
  if (target.id === "detach") {
    return action("/api/relay/detach", () => "新端已断开，中继仅转发旧端", target);
  }
  if (target.id === "reset-all") {
    return action("/api/reset", () => "中继、旧端、新端均已重置", target);
  }
  const send = target.dataset.send;
  const sw = target.dataset.switch;
  if (send && sw) {
    const route = {
      template: "template",
      data: "data",
      data10: "data",
      unknown: "unknown-template",
      v9template: "v9-template",
      v9data: "v9-data",
      v9unsupported: "v9-unsupported-template",
      v9wrap: "v9-wraparound",
      mixed: "mixed",
    }[send];
    const count = send === "data10" ? 10 : 3;
    const label = {
      template: "模板已发往中继",
      data: `流记录已发往中继（${count} 条）`,
      data10: `流记录已发往中继（${count} 条）`,
      unknown: "含缺模板数据报文已发往中继",
      v9template: "v9 模板已发往中继（如受支持，中继会生成对应 IPFIX 模板）",
      v9data: "v9 数据已发往中继（3 条）",
      v9unsupported: "不支持的 v9 模板定义已发往中继，引用该模板号的 v9 数据将停发",
      v9wrap: "sysUpTime 回绕的 v9 流已发往中继",
      mixed: "v9 与 IPFIX 已交错发往中继（同一 UDP 端口）",
    }[send];
    const body = ["data", "data10", "unknown", "v9data", "mixed"].includes(send)
      ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ count }) }
      : { method: "POST" };
    return action(
      `/api/switch/${sw}/${route}`,
      () => `交换机 ${sw.toUpperCase()}：${label}`,
      target,
      body
    );
  }
});

setInterval(refresh, 3000);
setInterval(() => {
  $("#clock").textContent = new Date().toLocaleTimeString("zh-CN");
}, 1000);
refresh();
