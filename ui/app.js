"use strict";
const $ = id => document.getElementById(id);
const fa = n => Number(n).toLocaleString("fa-IR", { maximumFractionDigits: 1 });

const states = {
  idle: ["قطع", "اینترنت شما مستقیم و بدون تونل است."],
  connecting: ["در حال اتصال", "اگر سیستم اجازه‌ی مدیر خواست، تأیید کنید."],
  connected: ["متصل", "همه‌ی ترافیک سیستم از سرور شما می‌گذرد."],
  reconnecting: ["در حال اتصال مجدد", "تونل قطع شده است. تا وصل شدن دوباره، اینترنت مسدود می‌ماند."],
  blocked: ["اینترنت مسدود است", "تونل برقرار نیست و برای جلوگیری از نشت، اینترنت بسته مانده است."],
};
const errors = {
  unreachable: "به سرور وصل نشد. IP، پورت و اینترنت خود را بررسی کنید.",
  auth: "سرور نام کاربری یا رمز را نپذیرفت.",
  hostkey: "کلید سرور با کلید ذخیره‌شده فرق دارد. اگر خودتان سرور را عوض نکرده‌اید، وصل نشوید.",
  forwarding: "این سرور اجازه‌ی تونل نمی‌دهد. گزینه‌ی AllowTcpForwarding باید در تنظیمات SSH سرور فعال باشد.",
  dns: "سرور DNS از طریق تونل در دسترس نیست. DNS دیگری انتخاب کنید.",
  firewall: "تنظیم Kill Switch در فایروال سیستم ناموفق بود.",
  tun: "ساخت کارت شبکه‌ی مجازی ناموفق بود.",
  admin: "اجازه‌ی مدیر سیستم داده نشد یا سرویس برنامه اجرا نشد.",
  keychain: "ذخیره یا خواندن رمز از محل امن سیستم ناموفق بود.",
  busy: "این کار هنگام اتصال ممکن نیست. اول اتصال را قطع کنید.",
  unknown: "خطای ناشناخته.",
};
const inputErrors = {
  host: "آدرس سرور درست نیست.", port: "پورت باید بین ۱ تا ۶۵۵۳۵ باشد.",
  user: "نام کاربری را وارد کنید.", password: "رمز عبور را وارد کنید.", dns: "آدرس DNS درست نیست.",
  name: "نام خیلی طولانی است.", udp_port: "پورت udpgw باید بین ۱ تا ۶۵۵۳۵ باشد.", profile: "اول یک سرور اضافه یا انتخاب کنید.",
};

const checkNames = {
  ip: "IP عمومی برنامه‌ها", dns: "DNS سیستم", ipv6: "IPv6", udp: "UDP (تماس و بازی)", bypass: "دور زدن تونل با کارت شبکه",
  bypass_dns: "DNS از کارت شبکه", webrtc: "WebRTC مرورگر",
};
const checkTexts = {
  pass: { ip: "همان IP سرور", dns: "از داخل تونل", ipv6: "بسته", udp: "بسته", bypass: "بسته", bypass_dns: "بسته", webrtc: "IP واقعی دیده نشد" },
  fail: { ip: "IP دیگری دیده شد", dns: "بیرون از تونل", ipv6: "باز است", udp: "باز است", bypass: "باز است", bypass_dns: "باز است", webrtc: "IP دیده شد" },
};
const icons = {
  pass: "M20 6 9 17l-5-5", fail: "M18 6 6 18M6 6l12 12", unknown: "M5 12h14",
  edit: "M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z",
};
const icon = d => {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  const p = document.createElementNS(s.namespaceURI, "path");
  p.setAttribute("d", d);
  s.append(p);
  return s;
};
const el = (tag, cls, ...kids) => { const e = document.createElement(tag); e.className = cls; e.append(...kids); return e; };

let view = null, editing = "", pings = {}, listKey = "", leakKey = "", rtcKey = "", rtc = null;
let state = "", busy = false, gone = false, localError = "", history = [], lastPingShown = 0;

async function api(path, body) {
  const r = await fetch("/api/" + path, body === undefined ? {} : { method: "POST", body: JSON.stringify(body) });
  if (r.status === 403) throw { error: "session" };
  const v = await r.json();
  if (!r.ok) throw v;
  return v;
}

function message(e) {
  if (e.error === "session") return "این صفحه منقضی شده است. برنامه را دوباره باز کنید.";
  if (e.error === "input") return inputErrors[e.detail] || "مقدار واردشده درست نیست.";
  if (e.error === "domain") return /^\d+$/.test(e.detail) ? "حداکثر ۱۰۰۰ سایت می‌توانید وارد کنید." : `این نام سایت درست نیست: ${e.detail}`;
  if (!e.error) return "ارتباط با برنامه قطع شد.";
  const text = errors[e.error] || errors.unknown;
  return ["firewall", "tun", "unknown", "keychain"].includes(e.error) && e.detail ? `${text} (${e.detail})` : text;
}

function ask(title, text, okLabel, code) {
  $("dtitle").textContent = title;
  $("dtext").textContent = text;
  $("dok").textContent = okLabel;
  $("dcode").hidden = !code;
  $("dcode").textContent = code || "";
  const d = $("dialog");
  d.returnValue = "";
  d.showModal();
  return new Promise(res => d.addEventListener("close", () => res(d.returnValue === "ok"), { once: true }));
}
$("dok").onclick = () => $("dialog").close("ok");
$("dcancel").onclick = () => $("dialog").close("");

const bytes = n => {
  const units = ["بایت", "کیلوبایت", "مگابایت", "گیگابایت"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${fa(n)} ${units[i]}`;
};
const total = t => t.up + t.down;
const pingText = v => v < 0 ? "نامشخص" : `${fa(v)} میلی‌ثانیه`;
const duration = since => {
  const s = Math.max(0, Math.floor((Date.now() - new Date(since)) / 1000));
  const p = n => String(n).padStart(2, "0");
  return `${p(Math.floor(s / 3600))}:${p(Math.floor(s / 60) % 60)}:${p(s % 60)}`.replace(/\d/g, d => "۰۱۲۳۴۵۶۷۸۹"[d]);
};

function render(v) {
  const s = v.status;
  if (s.state !== state) {
    if (s.state === "connected") history = [];
    state = s.state;
    const logo = state === "connected" ? "icon-on.svg" : "icon-off.svg";
    $("logo").src = logo;
    $("favicon").href = logo;
  }
  const [title, hint] = states[state];
  $("state").textContent = title;
  const direct = v.settings.direct_on && (v.settings.direct || []).length;
  $("hint").textContent = state === "connected" && direct ? "ترافیک سیستم از سرور شما می‌گذرد، به جز سایت‌های بدون تونل." : hint;
  $("dot").className = "dot " + state;

  const active = state === "connected" || state === "connecting" || state === "reconnecting";
  $("main").textContent = state === "connected" ? "قطع اتصال" : active ? "لغو" : state === "blocked" ? "اتصال دوباره" : "اتصال";
  $("main").disabled = busy || (!active && !v.active);
  const second = s.error === "hostkey" ? "پذیرفتن کلید جدید" : state === "blocked" ? "باز کردن اینترنت" : "";
  $("second").hidden = !second;
  $("second").textContent = second;
  $("second").dataset.action = s.error === "hostkey" ? "forget" : "unblock";
  $("second").disabled = busy;

  const err = localError || (s.error ? message(s) : "");
  $("error").hidden = !err;
  $("error").textContent = err;

  $("live").hidden = state !== "connected";
  $("leak").hidden = state !== "connected";
  if (state === "connected") {
    $("ip").textContent = s.exit_ip ? s.exit_ip + (s.exit_loc ? ` (${s.exit_loc})` : "") : "…";
    $("downrate").textContent = bytes(s.down_rate) + " در ثانیه";
    $("uprate").textContent = bytes(s.up_rate) + " در ثانیه";
    $("used").textContent = `${bytes(s.down)} دانلود، ${bytes(s.up)} آپلود`;
    const current = v.profiles.find(p => p.id === s.profile) || {};
    $("udp").textContent = s.udp ? "فعال" : current.udp_off ? "خاموش" : "روی سرور نصب نیست";
    $("udphelp").hidden = s.udp || current.udp_off;
    $("sping").textContent = pingText(s.server_ping);
    $("nping").textContent = pingText(s.net_ping);
    $("time").textContent = duration(s.since);
    renderLeak(v);
    if (s.server_ping >= 0 && Date.now() - lastPingShown > 4500) {
      lastPingShown = Date.now();
      history = [...history, s.server_ping].slice(-60);
      $("chart").style.visibility = history.length > 2 ? "" : "hidden";
      const max = Math.max(...history, 10) * 1.1;
      $("chart").firstElementChild.setAttribute("points", history.map((p, i) => `${i * 300 / 59},${38 - p / max * 36}`).join(" "));
    }
  }

  renderFeatures(v);
  renderList(v, active);
  view = v;
}

let saving = false;
function renderFeatures(v) {
  const f = v.settings, s = v.status, connected = state === "connected";
  if (!saving) { $("adblock").checked = f.ad_block; $("directon").checked = f.direct_on; }
  $("adinfo").textContent = !f.ad_block ? "در همه‌ی برنامه‌ها، نه فقط مرورگر"
    : !connected ? "بعد از اتصال فعال می‌شود"
    : !s.ad_rules ? "در حال گرفتن فهرست تبلیغات" : `${fa(s.ad_hits)} درخواست در این اتصال بسته شد`;
  const n = (f.direct || []).length;
  $("directinfo").textContent = !n ? "سایتی انتخاب نشده است" : `${fa(n)} مورد${f.direct_on ? "، IP واقعی شما را می‌بینند" : ""}`;
}

async function saveSettings(change) {
  saving = true;
  $("ferror").hidden = true;
  try { await api("settings", { ...view.settings, ...change }); }
  finally { saving = false; await refresh(); }
}
const toggle = async change => {
  try { await saveSettings(change); } catch (e) { $("ferror").hidden = false; $("ferror").textContent = message(e); }
};
$("adblock").onchange = e => toggle({ ad_block: e.target.checked });
$("directon").onchange = e => {
  if (e.target.checked && !(view.settings.direct || []).length) { e.target.checked = false; editDomains("direct"); return; }
  toggle({ direct_on: e.target.checked });
};

let domainKind = "";
function editDomains(kind) {
  domainKind = kind;
  const direct = kind === "direct";
  $("domtitle").textContent = direct ? "سایت‌های بدون تونل" : "استثناهای حذف تبلیغات";
  $("domtext").textContent = direct
    ? "این سایت‌ها مستقیم باز می‌شوند و IP واقعی شما را می‌بینند. مناسب سایت‌هایی که از خارج باز نمی‌شوند. برای همه‌ی سایت‌های ایرانی بنویسید ir."
    : "اگر سایتی با حذف تبلیغات درست کار نکرد، نامش را اینجا بنویسید.";
  $("domlist").value = (view.settings[kind] || []).join("\n");
  $("domlist").placeholder = direct ? "bank.ir" : "example.com";
  $("domerror").hidden = true;
  $("domains").showModal();
}
$("adedit").onclick = () => editDomains("ad_allow");
$("directedit").onclick = () => editDomains("direct");
$("domcancel").onclick = () => $("domains").close();
$("dform").onsubmit = async e => {
  e.preventDefault();
  $("domsave").disabled = true;
  const list = $("domlist").value.split(/[\s,،]+/).filter(Boolean);
  const change = { [domainKind]: list };
  // Entering the first sites means they should be used.
  if (domainKind === "direct") change.direct_on = list.length > 0 && (view.settings.direct_on || !(view.settings.direct || []).length);
  try { await saveSettings(change); $("domains").close(); }
  catch (err) { $("domerror").hidden = false; $("domerror").textContent = message(err); }
  $("domsave").disabled = false;
};
$("extension").onclick = async () => {
  try {
    const { path } = await api("extension", {});
    if (await ask("نصب افزونه‌ی مرورگر", "در Chrome یا Edge صفحه‌ی افزونه‌ها (chrome://extensions) را باز کنید، Developer mode را روشن کنید، Load unpacked را بزنید و این پوشه را انتخاب کنید. پوشه را پاک نکنید.", "کپی مسیر", path)) {
      await navigator.clipboard.writeText(path);
    }
  } catch (e) { $("ferror").hidden = false; $("ferror").textContent = message(e); }
};

function renderLeak(v) {
  const l = v.leak, s = v.status;
  // The browser part has to run here, because only a browser has WebRTC.
  const key = `${s.session} ${s.exit_ip} ${l.at}`;
  if (l.checks && key !== rtcKey) { rtcKey = key; rtc = null; webrtc(s.exit_ip).then(c => { if (rtcKey === key) rtc = c; }); }
  const running = l.running || !l.checks || !rtc;
  $("leakrun").disabled = running;
  const checks = running ? [] : [...l.checks, rtc];
  const has = x => checks.some(c => c.result === x);
  $("leaksum").textContent = running ? "در حال بررسی مسیرهای نشت"
    : has("fail") ? "نشت پیدا شد. تا برطرف شدن آن به این اتصال اعتماد نکنید."
    : has("unknown") ? "نشتی دیده نشد، ولی بعضی موارد بررسی نشدند." : "نشتی پیدا نشد.";
  const k = JSON.stringify(checks);
  if (k === leakKey) return;
  leakKey = k;
  $("checks").replaceChildren(...checks.map(c => {
    let text = c.result === "pass" && c.name === "udp" && c.detail ? "با IP سرور" : c.result === "unknown" ? "بررسی نشد" : checkTexts[c.result][c.name];
    if (c.result === "fail" && c.detail) text += ` (${c.detail})`;
    return el("li", c.result, icon(icons[c.result]), el("span", "name", checkNames[c.name]), el("span", "value", text));
  }));
}

// Collects the addresses that any web page could learn through WebRTC.
async function webrtc(exitIP) {
  const c = { name: "webrtc", result: "pass" };
  if (!window.RTCPeerConnection) return c;
  try {
    const pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }] });
    pc.createDataChannel("");
    pc.onicecandidate = e => {
      const ip = e.candidate && e.candidate.type === "srflx" && e.candidate.address;
      if (ip && ip !== exitIP) { c.result = "fail"; c.detail = ip; }
    };
    await pc.setLocalDescription(await pc.createOffer());
    await new Promise(r => setTimeout(r, 4000));
    pc.close();
  } catch { c.result = "unknown"; }
  return c;
}

function renderList(v, active) {
  const inUse = active ? v.status.profile : "";
  $("empty").hidden = v.profiles.length > 0;
  $("pingall").hidden = state !== "idle" || !v.profiles.length;
  const key = JSON.stringify([v.profiles, v.active, inUse, state, busy, pings]);
  if (key === listKey) return;
  listKey = key;
  const focused = document.activeElement && document.activeElement.dataset.key;
  $("list").replaceChildren(...v.profiles.map(p => {
    const current = inUse ? p.id === inUse : p.id === v.active;
    const usage = total(p.month) ? `امروز ${bytes(total(p.today))}، ۳۰ روز اخیر ${bytes(total(p.month))}` : "";
    const pick = el("button", "pick", el("span", "mark"),
      el("span", "text", el("span", "", p.name), el("span", "sub", p.name === p.host ? p.user : p.host), ...(usage ? [el("span", "sub", usage)] : [])),
      el("span", "ping", state === "idle" ? pings[p.id] || "" : ""));
    pick.dataset.key = "p" + p.id;
    pick.setAttribute("aria-pressed", current);
    pick.disabled = busy || state === "connecting";
    pick.onclick = () => choose(p, inUse);
    const edit = el("button", "icon", icon(icons.edit));
    edit.dataset.key = "e" + p.id;
    edit.title = "ویرایش";
    edit.setAttribute("aria-label", `ویرایش ${p.name}`);
    edit.hidden = p.id === inUse;
    edit.onclick = () => openEditor(p);
    return el("li", (current ? "active" : "") + (p.id === inUse && state === "connected" ? " live" : ""), pick, edit);
  }));
  if (focused) for (const b of $("list").querySelectorAll("button")) if (b.dataset.key === focused) b.focus();
}

const choose = (p, inUse) => {
  if (p.id === inUse) return;
  act(async () => {
    if (inUse && !await ask(`رفتن به ${p.name}`, "تا وصل شدن به سرور جدید، اینترنت بسته می‌ماند و چیزی نشت نمی‌کند.", "تعویض سرور")) return;
    await api("select", { id: p.id });
    if (inUse) await connect();
  });
};

async function refresh() {
  if (gone) return;
  try { render(await api("state")); }
  catch (e) {
    $("error").hidden = false;
    $("error").textContent = message(e);
    $("main").disabled = true;
  }
}

async function act(f) {
  busy = true; localError = "";
  $("main").disabled = $("second").disabled = true;
  try { await f(); } catch (e) { localError = message(e); }
  busy = false;
  await refresh();
}

// Accepts Persian and Arabic digits, which many keyboards produce.
const latin = s => s.trim().replace(/[۰-۹]/g, d => d.charCodeAt(0) - 0x6F0).replace(/[٠-٩]/g, d => d.charCodeAt(0) - 0x660);

async function connect() {
  const r = await api("connect", {});
  if (!r.trust) return;
  const yes = await ask("اولین اتصال به این سرور",
    "اثر انگشت سرور را بررسی کنید. بعد از تأیید، اگر این کلید عوض شود برنامه وصل نمی‌شود.",
    "تأیید و اتصال", `${r.trust.type}\n${r.trust.fingerprint}`);
  if (yes) await api("trust", { fingerprint: r.trust.fingerprint });
}

$("main").onclick = () => act(() =>
  ["connected", "connecting", "reconnecting"].includes(state) ? api("disconnect", {}) : connect());
$("second").onclick = () => act(async () => {
  if ($("second").dataset.action === "forget") {
    if (await ask("پذیرفتن کلید جدید", "فقط اگر سرور را خودتان دوباره نصب یا عوض کرده‌اید ادامه دهید.", "ادامه")) {
      await api("forget-key", {});
      await connect();
    }
  } else if (await ask("باز کردن اینترنت", "اینترنت بدون تونل باز می‌شود و IP واقعی شما دیده خواهد شد.", "باز کردن")) {
    await api("disconnect", {});
  }
});
$("udphelp").onclick = async () => {
  const p = view.profiles.find(p => p.id === view.status.profile) || {};
  const url = "https://raw.githubusercontent.com/da3m0nz/2BNet/main/server/install-udpgw.sh";
  const port = p.udp_port && p.udp_port !== 7300 ? `UDPGW_PORT=${p.udp_port} ` : "";
  const cmd = `curl -fsSLO ${url} && ${p.user === "root" ? "" : "sudo "}${port}bash install-udpgw.sh`;
  if (await ask("فعال کردن تماس و بازی", "SSH به‌تنهایی UDP را عبور نمی‌دهد. با SSH وارد سرور شوید و این دستور را یک بار اجرا کنید. برنامه‌ی کوچک udpgw نصب می‌شود که فقط از داخل سرور در دسترس است. بعد از نصب، 2BNet خودش آن را پیدا می‌کند.", "کپی دستور", cmd)) {
    await navigator.clipboard.writeText(cmd);
  }
};

$("leakrun").onclick = () => act(() => api("leaktest", {}));

$("pingall").onclick = async () => {
  $("pingall").disabled = true;
  await Promise.all(view.profiles.map(async p => {
    try {
      pings[p.id] = "…";
      const r = await api("ping", { host: p.host, port: p.port });
      pings[p.id] = r.recv === 0 ? "بی‌پاسخ" : `${fa(r.avg)} میلی‌ثانیه`;
    } catch (e) {
      pings[p.id] = e.error === "cooldown" ? "کمی صبر کنید" : "خطا";
    }
    renderList(view, false);
  }));
  $("pingall").disabled = false;
};

// ---- editor ----

function openEditor(p) {
  editing = p ? p.id : "";
  $("etitle").textContent = p ? "ویرایش سرور" : "سرور جدید";
  $("name").value = p && p.name !== p.host ? p.name : "";
  $("host").value = p ? p.host : "";
  $("port").value = p ? p.port : 22;
  $("user").value = p ? p.user : "";
  $("password").value = "";
  $("password").placeholder = p ? "ذخیره شده" : "";
  const dns = p ? p.dns : "1.1.1.1";
  const known = [...$("dns").options].some(o => o.value === dns);
  $("dns").value = known ? dns : "custom";
  $("dnsip").value = known ? "" : dns;
  $("customdns").hidden = known;
  $("udpon").checked = !p || !p.udp_off;
  $("udpport").value = p ? p.udp_port : 7300;
  $("delete").hidden = !p;
  $("eerror").hidden = true;
  $("editor").showModal();
}
const editorError = e => { $("eerror").hidden = false; $("eerror").textContent = message(e); };

$("add").onclick = () => openEditor(null);
$("ecancel").onclick = () => $("editor").close();
$("dns").onchange = () => { $("customdns").hidden = $("dns").value !== "custom"; };
$("form").onsubmit = async e => {
  e.preventDefault();
  $("save").disabled = true;
  try {
    await api("profile", {
      id: editing, name: $("name").value, host: latin($("host").value), port: Number(latin($("port").value)) || 0,
      udp_off: !$("udpon").checked, udp_port: Number(latin($("udpport").value)) || -1,
      user: $("user").value, password: $("password").value,
      dns: $("dns").value === "custom" ? latin($("dnsip").value) : $("dns").value,
    });
    delete pings[editing];
    localError = "";
    $("password").value = "";
    $("editor").close();
  } catch (err) { editorError(err); }
  $("save").disabled = false;
  refresh();
};
$("delete").onclick = async () => {
  if (!await ask("حذف سرور", "این سرور، رمز آن و آمار مصرفش پاک می‌شود.", "حذف")) return;
  try { await api("profile/delete", { id: editing }); $("editor").close(); } catch (err) { editorError(err); }
  refresh();
};

$("quit").onclick = () => act(async () => {
  const text = state === "idle" ? "برنامه بسته می‌شود." : "تونل قطع و اینترنت بدون تونل باز می‌شود. بستن این پنجره به‌تنهایی اتصال را قطع نمی‌کند.";
  if (!await ask("خروج از برنامه", text, "خروج")) return;
  await api("quit", {});
  gone = true;
  document.querySelector("main").innerHTML = "<section class='status'><div class='state'><strong>برنامه بسته شد</strong></div><p>می‌توانید این پنجره را ببندید.</p></section>";
  window.close();
});

refresh();
setInterval(refresh, 1000);
