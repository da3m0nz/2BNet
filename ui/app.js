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
  unknown: "خطای ناشناخته.",
};
const inputErrors = {
  host: "آدرس سرور درست نیست.", port: "پورت باید بین ۱ تا ۶۵۵۳۵ باشد.",
  user: "نام کاربری را وارد کنید.", password: "رمز عبور را وارد کنید.", dns: "آدرس DNS درست نیست.",
};

let state = "", loaded = false, busy = false, gone = false, localError = "", history = [], lastPingShown = 0;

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
    const icon = state === "connected" ? "icon-on.svg" : "icon-off.svg";
    $("logo").src = icon;
    $("favicon").href = icon;
  }
  const [title, hint] = states[state];
  $("state").textContent = title;
  $("hint").textContent = hint;
  $("dot").className = "dot " + state;

  const active = state === "connected" || state === "connecting" || state === "reconnecting";
  $("main").textContent = state === "connected" ? "قطع اتصال" : active ? "لغو" : state === "blocked" ? "اتصال دوباره" : "اتصال";
  $("main").disabled = busy;
  const second = s.error === "hostkey" ? "پذیرفتن کلید جدید" : state === "blocked" ? "باز کردن اینترنت" : "";
  $("second").hidden = !second;
  $("second").textContent = second;
  $("second").dataset.action = s.error === "hostkey" ? "forget" : "unblock";
  $("second").disabled = busy;

  const err = localError || (s.error ? message(s) : "");
  $("error").hidden = !err;
  $("error").textContent = err;

  $("live").hidden = state !== "connected";
  $("form").hidden = state === "connected";
  if (state === "connected") {
    $("ip").textContent = s.exit_ip ? s.exit_ip + (s.exit_loc ? ` (${s.exit_loc})` : "") : "…";
    $("verified").textContent = { ok: "از تونل می‌گذرد", fail: "تأیید نشد" }[v.verified] || "در حال بررسی";
    $("sping").textContent = pingText(s.server_ping);
    $("nping").textContent = pingText(s.net_ping);
    $("down").textContent = bytes(s.down);
    $("up").textContent = bytes(s.up);
    $("time").textContent = duration(s.since);
    if (s.server_ping >= 0 && Date.now() - lastPingShown > 4500) {
      lastPingShown = Date.now();
      history = [...history, s.server_ping].slice(-60);
      const max = Math.max(...history, 10) * 1.1;
      $("chart").firstElementChild.setAttribute("points", history.map((p, i) => `${i * 300 / 59},${38 - p / max * 36}`).join(" "));
    }
  }

  for (const el of $("form").querySelectorAll("input, select")) el.disabled = active || busy;
  if (!loaded) {
    loaded = true;
    const p = v.profile;
    $("host").value = p.host;
    $("port").value = p.port;
    $("user").value = p.user;
    $("password").placeholder = p.host ? "ذخیره شده" : "";
    const known = [...$("dns").options].some(o => o.value === p.dns);
    $("dns").value = known ? p.dns : "custom";
    $("dnsip").value = known ? "" : p.dns;
    $("customdns").hidden = known;
  }
}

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
  await api("profile", {
    host: latin($("host").value), port: Number(latin($("port").value)) || 0, user: $("user").value, password: $("password").value,
    dns: $("dns").value === "custom" ? latin($("dnsip").value) : $("dns").value,
  });
  $("password").value = "";
  $("password").placeholder = "ذخیره شده";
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
$("form").onsubmit = e => { e.preventDefault(); if (!$("main").disabled) $("main").click(); };
$("dns").onchange = () => { $("customdns").hidden = $("dns").value !== "custom"; };

$("ping").onclick = async () => {
  $("ping").disabled = true;
  $("pingresult").textContent = "در حال اندازه‌گیری";
  try {
    const r = await api("ping", { host: latin($("host").value), port: Number(latin($("port").value)) || 0 });
    $("pingresult").textContent = r.recv === 0 ? "پاسخی از سرور نرسید."
      : `${fa(r.avg)} میلی‌ثانیه (${fa(r.min)} تا ${fa(r.max)})` + (r.recv < r.sent ? `، ${fa(r.recv)} پاسخ از ${fa(r.sent)}` : "");
  } catch (e) {
    $("pingresult").textContent = e.error === "cooldown" ? `${fa(e.detail)} ثانیه‌ی دیگر دوباره بزنید.` : message(e);
  }
  $("ping").disabled = false;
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
