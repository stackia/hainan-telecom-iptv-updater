"use strict";
const $ = (id) => document.getElementById(id);
const icons = {
  home: "M3 3h7v8H3z M14 3h7v5h-7z M3 15h7v6H3z M14 12h7v9h-7z",
  list: "M4 6h.5m4 0H21M4 12h.5m4 0H21M4 18h.5m4 0H21",
  guide: "M4 5h16v16H4zM4 10h16M8 3v4m8-4v4M8 14h1m4 0h3m-8 3h4",
  settings:
    "M3 6h10m4 0h4M3 12h4m4 0h10M3 18h10m4 0h4M13 4h4v4h-4zM7 10h4v4H7zM13 16h4v4h-4z",
  exit: "M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5",
  run: "M6 4l13 8-13 8z",
  link: "M10 14l4-4m-6 1-3 3a4.3 4.3 0 0 0 6 6l3-3m2-4 3-3a4.3 4.3 0 0 0-6-6l-3 3",
  download: "M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4",
  file: "M5 3h9l5 5v13H5zM14 3v6h5M9 13h6m-6 4h4",
  save: "M4 4h13l3 3v13H4zM8 20v-7h8v7M8 4v5h7V4",
  close: "M6 6l12 12M6 18 18 6",
  clock: "M4 11A8 8 0 1 1 6 18M4 5v6h6m2-4v6l3 2",
  tv: "M3 5h18v13H3zM8 21h8",
  check: "M21 12a9 9 0 1 1-9-9 9 9 0 0 1 9 9M8 12l3 3 5-6",
  empty: "M21 12a9 9 0 1 1-9-9 9 9 0 0 1 9 9",
  bars: "M4 20V9m8 11V4m8 16v-7",
};
function icon(name) {
  return `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="${icons[name]}"/></svg>`;
}
document
  .querySelectorAll("[data-icon]")
  .forEach((el) => el.insertAdjacentHTML("afterbegin", icon(el.dataset.icon)));
const esc = (value) =>
  String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
const fmt = (n) => (n == null ? "—" : n.toLocaleString("zh-CN"));
const dateTime = (t) => (t ? t.slice(5, 16).replace("T", " ") : "—");
const duration = (n) =>
  n == null
    ? "—"
    : n < 60
      ? n + " 秒"
      : Math.floor(n / 60) + " 分 " + (n % 60) + " 秒";
const hours = (n) =>
  n === 0
    ? "0"
    : n < 60
      ? n + " 秒"
      : Math.floor(n / 3600) + "h " + Math.floor((n % 3600) / 60) + "m";
const empty = (n, msg) =>
  `<tr><td colspan="${n}" class="empty">${msg}</td></tr>`;
const sources = {
  official: "海南台官方",
  private: "专网",
  public: "公网 A",
  backup: "公网 B",
  extra: "公网 C",
  missing: "无节目",
  cache: "上次结果",
};
const steps = {
  source: "公共源",
  playlist: "回看",
  private: "专网",
  public: "公网",
  merge: "合并",
  publish: "发布",
};
const labels = {
  success: "已完成",
  warning: "有提醒",
  error: "失败",
  running: "运行中",
  missing: "待运行",
  exact: "完全一致",
  equivalent: "等价名称",
  mismatch: "名称差异",
  channel_list_only: "仅专网",
  m3u_only: "仅 M3U",
};
const badge = (kind, label) =>
  `<span class="badge ${kind}">${esc(label ?? labels[kind])}</span>`;
const trigger = { cron: "定时", cli: "命令行", manual: "手动" };
const pages = {
  home: ["运行概览", ""],
  channels: [
    "频道对比",
    "按组播地址对照专网与公共 M3U，已合并匹配的同址别名。",
  ],
  guide: ["节目单", "选择日期或频道，查看选源评分和具体播出时间。"],
  settings: ["设置", "管理播放列表、运行计划和访问凭据。"],
};
let config,
  state,
  quality = {},
  comparison = {},
  filter = "",
  timer,
  toastTimer,
  dirty = false,
  loaded = "";
function toast(msg) {
  clearTimeout(toastTimer);
  $("toast").textContent = msg;
  $("toast").hidden = false;
  toastTimer = setTimeout(() => ($("toast").hidden = true), 3800);
}
function modal(title, body) {
  $("dialog").querySelector("h2").textContent = title;
  $("body").innerHTML = body;
  $("dialog").showModal();
}
$("close").onclick = () => $("dialog").close();
$("dialog").onclick = (e) => {
  if (e.target === $("dialog")) $("dialog").close();
};
function loggedOut() {
  clearTimeout(timer);
  $("login").hidden = false;
  $("app").hidden = true;
  $("dialog").close();
  $("password").focus();
}
async function api(name, body) {
  const r = await fetch(
    "/api/" + name,
    body === undefined
      ? {}
      : {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-IPTV": "1" },
          body: JSON.stringify(body),
        },
  );
  const reply = await r.json();
  if (!r.ok) {
    if (r.status === 401) loggedOut();
    throw new Error(reply.error || "请求失败");
  }
  return reply;
}
$("access").onsubmit = async (e) => {
  e.preventDefault();
  $("loginError").textContent = "";
  try {
    await api("login", { password: $("password").value });
    $("password").value = "";
    await boot();
  } catch (e) {
    $("loginError").textContent = e.message;
  }
};
$("logout").onclick = async () => {
  try {
    await api("logout", {});
    location.reload();
  } catch (e) {
    toast(e.message);
  }
};
$("run").onclick = async () => {
  if (dirty && !confirm("设置尚未保存。继续使用上一次保存的配置运行？")) return;
  $("run").disabled = true;
  try {
    await api("run", {});
    toast("任务已启动");
  } catch (e) {
    toast(e.message);
  }
  await refresh();
};
function current() {
  const key = location.hash.slice(1);
  return Object.hasOwn(pages, key) ? key : "home";
}
function navigate() {
  const key = current();
  for (const name of Object.keys(pages)) $(name).hidden = name !== key;
  document.querySelectorAll("nav a").forEach((a) => {
    if (a.hash === "#" + key) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  $("title").textContent = pages[key][0];
  $("hint").textContent =
    key === "home" ? `${state.today}　·　北京时间 UTC+8` : pages[key][1];
  $("run").hidden = key === "settings";
  if (key === "channels") showChannels();
  if (key === "guide") showGuide();
  requestAnimationFrame(() => window.scrollTo(0, 0));
  overview();
}
window.onhashchange = () => {
  if (state) navigate();
};
async function refresh() {
  clearTimeout(timer);
  try {
    const s = await api("status");
    const version = [
      s.today,
      s.history[0]?.finished,
      s.current?.playlist_at,
      s.current?.epg_at,
    ].join();
    state = s;
    if (loaded !== version) {
      [quality, comparison] = await Promise.all([
        api("quality"),
        api("comparison"),
      ]);
      loaded = version;
      const dates = Object.keys(quality).sort(),
        old = $("day").value;
      $("day").innerHTML = dates
        .map(
          (d) =>
            `<option value="${esc(d)}">${esc(d)}${s.today === d ? " · 今天" : ""}</option>`,
        )
        .join("");
      $("day").value = dates.includes(old)
        ? old
        : dates.includes(s.today)
          ? s.today
          : dates.at(-1) || "";
      showGuide();
      showChannels();
      showChart();
    }
    overview();
    $("connection").classList.remove("offline");
    $("connection").textContent = "已连接";
  } catch (e) {
    $("connection").textContent = "连接中断";
    $("connection").classList.add("offline");
    if (!state) throw e;
  } finally {
    if ($("login").hidden)
      timer = setTimeout(refresh, state?.running ? 2500 : 15000);
  }
}
async function boot() {
  try {
    config = await api("config");
    renderForm();
    $("login").hidden = true;
    await refresh();
    navigate();
    $("app").hidden = false;
  } catch (e) {
    loggedOut();
    if (e.message !== "请登录") $("loginError").textContent = e.message;
  }
}
const pubLabel = (r) =>
  ({ off: "未开启", skipped: "跳过", unchanged: "无变化" })[r.publication] ||
  (r.publication
    ? esc(r.publication.slice(0, 7))
    : r.stage === "publish" && r.status === "error"
      ? "发布失败"
      : "—");
function overview() {
  const s = state,
    r = s.current || s.history[0],
    all = [s.current, ...s.history].filter(Boolean);
  const a = all.find((i) => i.playlist_at),
    b = all.find((i) => i.epg_at),
    d = b?.epg;
  const errors = r?.status === "error" ? [r.message] : [];
  const notice = $("notice");
  notice.hidden = true;
  if (
    current() !== "settings" &&
    (!s.ready || errors.length || r?.warnings.length)
  ) {
    notice.hidden = false;
    notice.classList.toggle("warn", s.ready);
    notice.innerHTML = !s.ready
      ? '请先填写机顶盒凭据，再开始采集。<a href="#settings">配置凭据 →</a>'
      : esc([...errors, ...r.warnings].join(" · "));
  }
  $("run").disabled = s.running || !s.ready;
  $("run").innerHTML =
    icon(s.running ? "clock" : "run") + (s.running ? "正在运行" : "立即运行");
  const metrics = [
    [
      "公共频道",
      a?.entries,
      null,
      a ? `专网下发 ${a.channels} 个频道` : "等待同步播放列表",
      "tv",
      "",
    ],
    [
      "已匹配回看",
      a?.replay,
      null,
      a ? `名称差异 ${a.comparison.mismatch} 个` : "等待专网鉴权",
      "clock",
      "violet",
    ],
    [
      "节目单覆盖",
      d?.channels,
      d?.targets,
      d ? `${d.good} 个频道覆盖 ≥ 23h` : "等待合并节目单",
      "guide",
      "green",
    ],
    [
      "节目总数",
      b?.total,
      null,
      b ? `共 ${b.days} 天 · 当天 ${fmt(d.programmes)} 条` : "包含历史与预告",
      "bars",
      "orange",
    ],
  ];
  $("metrics").innerHTML = metrics
    .map(
      ([name, n, total, desc, ico, color]) =>
        `<article class="panel metric"><div>${name}<span class="symbol ${color}">${icon(ico)}</span></div><b>${fmt(n)}${total ? `<span>/ ${total}</span>` : ""}</b><p>${desc}</p></article>`,
    )
    .join("");
  const names = Object.keys(steps),
    at = names.indexOf(r?.stage);
  $("job").innerHTML =
    `<div class="sectionTitle"><h2>${s.running ? "当前任务" : "最近任务"}</h2>${badge(r?.status || "missing")}</div>
 <div class="timeline">${names
   .map((key, i) => {
     const cls =
       i < at || (i === at && ["success", "warning"].includes(r?.status))
         ? "ok"
         : i === at
           ? s.running
             ? "active"
             : "failed"
           : "";
     return `<span class="${cls}">${icon({ ok: "check", failed: "close", active: "clock" }[cls] || "empty")}${key === "publish" && r?.publication === "off" ? "未发布" : steps[key]}</span>`;
   })
   .join("")}</div>
 ${s.running ? `<div><progress ${r.steps ? `max="${r.steps}" value="${r.done}"` : ""}></progress><p>${esc(r.message)}</p></div>` : ""}
 <div class="foot"><div class="jobline">开始时间<b>${dateTime(r?.started)}</b></div><div class="jobline">下次运行<b>${s.next ? dateTime(s.next) : s.ready ? "定时已关闭" : "等待配置"}</b></div><div class="jobline">GitHub 发布<b>${r ? pubLabel(r) : config.publish ? "已开启" : "未开启"}</b></div></div>`;
  $("m3uInfo").textContent = s.playlist
    ? `更新于 ${dateTime(a?.playlist_at)}`
    : "尚未生成";
  $("epgInfo").textContent = s.epg
    ? `更新于 ${dateTime(b?.epg_at)}`
    : "尚未生成";
  $("copy").disabled = !s.playlist;
  $("copyGuide").disabled = !s.epg;
  for (const [id, exists] of [
    ["m3uDownload", s.playlist],
    ["epgDownload", s.epg],
  ]) {
    $(id).classList.toggle("disabled", !exists);
    $(id).tabIndex = exists ? 0 : -1;
  }
  $("history").innerHTML =
    s.history
      .map(
        (i, n) =>
          `<tr><td>${dateTime(i.started)}</td><td>${trigger[i.trigger]}</td><td>${duration(Math.round((new Date(i.finished) - new Date(i.started)) / 1000))}</td><td>${fmt(i.replay)}</td><td>${fmt(i.total)}</td><td>${pubLabel(i)}</td><td><button class="text" data-index="${n}">${badge(i.status)} ›</button></td></tr>`,
      )
      .join("") || empty(7, "暂无记录，首次运行完成后会显示在这里。");
}
function privateLog(r) {
  const events = r.private_failures;
  if (!events?.length)
    return r.errors && !events
      ? "<p>此记录仅有专网失败次数，未保存异常明细。</p>"
      : "";
  const counts = Object.entries(r.failure_counts || {})
    .map(([label, count]) => esc(label) + " × " + fmt(count))
    .join("　");
  const rows = events.map((e) => {
    const channel = e.day
      ? `${esc(e.channel)}<br><small>${esc(e.code)} · ${esc(e.day)}</small>`
      : "鉴权与频道列表";
    return `<tr><td>${esc(e.time.slice(11, 19))}</td><td>${channel}</td>
      <td>${esc(e.error)}${e.http ? "<br>HTTP " + esc(e.http) : ""}</td>
      <td>${fmt(e.ms)} ms</td></tr>`;
  });
  return `<h3>专网异常 · ${fmt(r.errors || events.length)} 次</h3>
    ${counts ? "<p>" + counts + "</p>" : ""}
    ${r.errors > events.length ? "<p>仅展示前 " + events.length + " 条</p>" : ""}
    <div class="scroll"><table class="failures"><thead><tr>
    <th>北京时间</th><th>频道 / 节目日期</th><th>异常 / HTTP</th><th>耗时</th>
    </tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
}
$("history").onclick = (e) => {
  const btn = e.target.closest("[data-index]");
  if (!btn) return;
  const r = state.history[btn.dataset.index];
  const github = [
    r.via_raw ? "本轮通过 GitHub Raw 读取" : "",
    r.api_limit
      ? `同步时 GitHub API 剩余　${fmt(r.api_remaining)} / ${fmt(r.api_limit)}`
      : "",
    r.pat_expires
      ? `PAT 到期时间　${r.pat_expires.slice(0, 16).replace("T", " ")}（北京时间）`
      : "",
  ]
    .filter(Boolean)
    .map((line) => `<p>${esc(line)}</p>`)
    .join("");
  modal(
    "运行详情",
    `<p>${dateTime(r.started)} → ${dateTime(r.finished)} · ${trigger[r.trigger]}触发</p><p>${badge(r.status)}　${esc(r.message)}</p><p>最后阶段　${steps[r.stage] || "准备"}</p><p>公共 M3U　${{ github: "GitHub main", local: "本地", cache: "缓存", bundled: "镜像内置" }[r.origin] || "—"}</p>${github}<p>历史缓存　${fmt(r.cache_hits)} 组 · 补回 ${fmt(r.restored)} 条</p><p>发布结果　${pubLabel(r)}</p>${r.warnings.map((w) => `<p>${esc(w)}</p>`).join("")}${privateLog(r)}`,
  );
};
function showChart() {
  const dates = Object.keys(quality).sort();
  $("chart").innerHTML =
    '<div class="sectionTitle"><h2>每日节目单来源</h2><a href="#guide">查看节目单 →</a></div>';
  if (!dates.length) {
    $("chart").innerHTML +=
      `<div class="center">${icon("bars")}运行后可查看每天的频道覆盖与来源</div>`;
    return;
  }
  const max = Object.keys(quality[dates[0]]).length;
  const names = ["专网", "海南台", "公网", "上次结果", "无节目"];
  const bars = dates
    .map((d) => {
      const nums = [0, 0, 0, 0, 0];
      for (const row of Object.values(quality[d]))
        nums[
          {
            private: 0,
            official: 1,
            public: 2,
            backup: 2,
            extra: 2,
            cache: 3,
            missing: 4,
          }[row.source.split(":")[0]]
        ]++;
      let y = max;
      const rects = nums
        .map(
          (n, i) =>
            `<rect class="c${[0, 4, 1, 2, 3][i]}" width="10" height="${n}" y="${(y -= n)}"/>`,
        )
        .join("");
      const title =
        d + " · " + nums.map((n, i) => names[i] + " " + n).join(" · ");
      return `<button class="bar ${state.today === d ? "today" : ""}" data-day="${d}" aria-label="${title}" title="${title}"><svg viewBox="0 0 10 ${max}" preserveAspectRatio="none">${rects}</svg><span>${state.today === d ? "今天" : dates.length > 10 ? d.slice(-2) : d.slice(5).replace("-", "/")}</span></button>`;
    })
    .join("");
  $("chart").innerHTML +=
    `<div class="legend">${names.map((n, i) => `<span><i class="c${[0, 4, 1, 2, 3][i]}"></i>${n}</span>`).join("")}</div><div class="plot"><div class="axis first"><span>${max}</span></div><div class="axis half"><span>${Math.round(max / 2)}</span></div><div class="axis last"><span>0</span></div>${bars}</div>`;
}
$("chart").onclick = (e) => {
  const d = e.target.closest("[data-day]");
  if (d) {
    $("day").value = d.dataset.day;
    $("source").value = "";
    $("findTV").value = "";
    location.hash = "guide";
  }
};

function showChannels() {
  const q = $("find").value.trim().toLowerCase();
  const rows = [
    ...(comparison.results || []),
    ...(comparison.m3u_only || []).map((row) => ({
      ...row,
      status: "m3u_only",
    })),
  ].filter(
    (r) => !($("hidePlaceholders").checked && /^占位\d+$/.test(r.m3u_name)),
  );
  const names = [
    "",
    "mismatch",
    "m3u_only",
    "channel_list_only",
    "equivalent",
    "exact",
  ];
  $("filters").innerHTML = names
    .map(
      (k) =>
        `<button data-key="${k}" class="${filter === k ? "active" : ""}">${labels[k] || "全部"} ${rows.filter((r) => !k || k === r.status).length}</button>`,
    )
    .join("");
  const picked = rows
    .filter(
      (r) =>
        (!filter || r.status === filter) &&
        [r.m3u_name, r.channel_list_name, r.multicast_addr]
          .join(" ")
          .toLowerCase()
          .includes(q),
    )
    .sort((a, b) => names.indexOf(a.status) - names.indexOf(b.status));
  $("rowCount").textContent = `显示 ${picked.length} 项`;
  $("diff").innerHTML =
    picked
      .map(
        (r) =>
          `<tr><td>${esc(r.m3u_name || "—")}</td><td>${esc(r.channel_list_name || "—")}</td><td>${esc(r.user_channel_id || "—")}</td><td><code>${esc(r.multicast_addr)}</code></td><td>${badge(r.status)}</td></tr>`,
      )
      .join("") ||
    empty(
      5,
      comparison.summary
        ? "没有符合条件的频道"
        : "请先运行任务，获取频道对比。",
    );
}
$("filters").onclick = (e) => {
  const btn = e.target.closest("button");
  if (btn) {
    filter = btn.dataset.key;
    showChannels();
  }
};
$("find").oninput = $("hidePlaceholders").onchange = showChannels;
function showGuide() {
  const q = $("findTV").value.trim().toLowerCase(),
    type = $("source").value;
  const entries = Object.entries(quality[$("day").value] || {});
  const picked = entries.filter(
    ([k, v]) =>
      k.toLowerCase().includes(q) &&
      (!type ||
        (type === "weak"
          ? v.seconds < 82800
          : v.source.split(":")[0] === type)),
  );
  $("guideCount").textContent =
    `${picked.length} 个频道 · ${fmt(picked.reduce((n, [, r]) => n + r.count, 0))} 条节目`;
  $("quality").innerHTML =
    picked
      .map(([k, v]) => {
        const src = v.source.split(":")[0];
        return `<tr><td><b>${esc(k)}</b></td><td>${badge(src, sources[src])}</td><td>${v.count}</td><td><div class="cover"><progress class="${v.seconds < 82800 ? "low" : ""}" max="86400" value="${v.seconds}"></progress>${hours(v.seconds)}</div></td><td>${hours(v.gap)}</td><td>${v.added || "—"}</td><td><button class="text" data-tv="${esc(k)}">详情 ›</button></td></tr>`;
      })
      .join("") ||
    empty(
      7,
      entries.length ? "没有符合条件的频道" : "请先运行任务，生成节目单。",
    );
}
$("day").onchange = $("source").onchange = $("findTV").oninput = showGuide;
$("quality").onclick = async (e) => {
  const button = e.target.closest("[data-tv]");
  if (!button) return;
  const id = button.dataset.tv,
    day = $("day").value,
    r = quality[day][id];
  const score = Object.entries(r.scores)
    .map(
      ([s, m]) =>
        `<tr><td>${esc(sources[s.split(":")[0]])} ${r.source === s ? "✓" : ""}<br><small>${esc(s.split(":").slice(1).join(":"))}</small></td><td>${m.score}</td><td>${m.agreement == null ? "—" : m.agreement + "%"} ${m.conflict ? "· 排除" : ""}</td><td>${hours(m.seconds)}</td><td>${hours(m.gap)}</td><td>${m.count}</td></tr>`,
    )
    .join("");
  if (!score) {
    modal(
      id + " · " + day,
      "<p>当天没有匹配的节目，未使用其他日期的节目填充。</p>",
    );
    return;
  }
  try {
    const { rows } = await api(
      "programmes?" + new URLSearchParams({ day, id }),
    );
    modal(
      id + " · " + day,
      `<p>✓ 为主来源，表中展示原始分数。另补入 ${r.added} 条不冲突的完整节目。</p>
  <div class="scroll"><table><thead><tr><th>候选</th><th>分数</th><th>时刻吻合</th><th>覆盖</th><th>最长空档</th><th>条数</th></tr></thead><tbody>${score}</tbody></table></div>
  <h3>最终节目单</h3><table><tbody>${rows.map(([start, stop, title]) => `<tr><td>${esc(start)} – ${esc(stop)}</td><td>${esc(title)}</td></tr>`).join("")}</tbody></table>`,
    );
  } catch (e) {
    toast(e.message);
  }
};
$("rules").onclick = () =>
  modal(
    "节目单选源规则",
    `<p>每台每天单独比较，先按上游频道 ID 分组。专网高清和超高清、同名公网频道分别评分。</p><p>全天覆盖 70 分，18:00–23:00 覆盖 15 分，连续性 10 分，标题多样性 5 分。笼统名称和重叠会扣分，完全重复的条目只计一次。相差不超过 1.5 分时优先专网时刻。</p><p>海南台官方排期达到 23 小时、80 分和 8 条节目时优先采用。否则用至少 6 小时、8 条节目的专网排期校对。聚合源或上次结果有至少 8 条但不到 35% 的参考开始时间能在 ±90 秒内对上时，排除该候选。</p><p>只在空档补入至少一分钟、不与已有节目冲突的完整条目。上次同日结果显著更好时可以保留。无匹配数据的频道留空。</p>`,
  );
async function copy(url) {
  try {
    await navigator.clipboard.writeText(url);
    toast("已复制链接");
  } catch {
    modal(
      "复制订阅地址",
      `<p>请选中下方链接复制。私有链接仅供本人使用。</p><input id="manualCopy" aria-label="订阅地址" readonly value="${esc(url)}">`,
    );
    $("manualCopy").select();
  }
}
$("copy").onclick = async () => {
  try {
    const data = await api("playlist-link", {});
    await copy(location.origin + data.path);
  } catch (e) {
    toast(e.message);
  }
};
$("copyGuide").onclick = () => copy(location.origin + "/epg.xml.gz");
$("rotate").onclick = async () => {
  if (
    !confirm(
      "更换后旧的 M3U 订阅链接立即失效，需要在播放器里重新设置。继续吗？",
    )
  )
    return;
  try {
    await api("rotate-key", {});
    toast("密钥已更换，请重新复制订阅链接");
  } catch (e) {
    toast(e.message);
  }
};
const form = $("form");
function unsaved() {
  dirty = true;
  $("saveStatus").textContent = "有未保存的修改";
}
form.oninput = unsaved;
window.onbeforeunload = (e) => {
  if (dirty) {
    e.preventDefault();
    e.returnValue = true;
  }
};
$("presets").onclick = (e) => {
  if (e.target.value) {
    form.elements.cron.value = e.target.value;
    unsaved();
  }
};
$("useServer").onclick = () => {
  form.elements.epg_url.value = location.origin + "/epg.xml.gz";
  unsaved();
};
function renderForm() {
  dirty = false;
  $("saveStatus").textContent = "修改将在下一轮运行生效";
  $("secrets").innerHTML = Object.entries({
    authenticator: "Authenticator",
    password: "IPTV 六位密码",
    pat: "GitHub 专用 PAT",
  })
    .map(([key, label]) => {
      const set = config.secrets[key],
        hint =
          set === "env"
            ? "由环境变量管理"
            : set
              ? "已配置，留空不变"
              : key === "password"
                ? "留空使用默认值 123456"
                : "尚未配置";
      return `<div class="secret"><label>${label}<input type="password" name="${key}" placeholder="${hint}" autocomplete="new-password" ${set === "env" ? "disabled" : ""}></label>${set === "saved" ? `<label class="inline"><input name="clear_${key}" type="checkbox">清除</label>` : ""}</div>`;
    })
    .join("");
  for (const [k, v] of Object.entries(config)) {
    const el = form.elements.namedItem(k);
    if (!el) continue;
    if (el.type === "checkbox") el.checked = v;
    else el.value = v;
  }
  if (!config.secrets.authenticator && !config.epg_url && !config.publish) {
    form.elements.epg_url.value = location.origin + "/epg.xml.gz";
  }
}
form.onreset = (e) => {
  e.preventDefault();
  renderForm();
};
form.onsubmit = async (e) => {
  e.preventDefault();
  const patch = {};
  for (const el of form.elements) {
    const k = el.name;
    if (!k || el.disabled || k.startsWith("clear_")) continue;
    if (Object.hasOwn(config.secrets, k)) {
      if (form.elements.namedItem("clear_" + k)?.checked) patch[k] = "";
      else if (el.value) patch[k] = el.value;
    } else
      patch[k] =
        el.type === "checkbox"
          ? el.checked
          : el.type === "number"
            ? el.valueAsNumber
            : el.value;
  }
  try {
    config = await api("config", patch);
    renderForm();
    await refresh();
    toast("设置已保存");
  } catch (e) {
    toast(e.message);
  }
};
boot();
