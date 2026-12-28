"use strict";
const $ = id => document.getElementById(id);

function show(s) {
  if (!s) { $("note").textContent = "افزونه پاسخ نداد. آن را دوباره بارگذاری کنید."; return; }
  $("on").checked = s.on;
  $("english").checked = s.english;
  $("english").disabled = !s.on;
  const p = s.on && !s.error && s.place;
  $("city").textContent = p ? [p.city, p.country].filter(Boolean).join(", ") : "";
  $("tz").textContent = p ? p.tz : "";
  $("ip").textContent = p ? p.ip : "";
  $("note").textContent = !s.on ? "خاموش است. سایت‌ها مکان و ساعت واقعی را می‌بینند."
    : s.error ? "مکان IP پیدا نشد. اتصال را بررسی کنید."
    : "اگر سرور را عوض کرده‌اید، صفحه‌های باز را دوباره بارگذاری کنید.";
}
const send = m => chrome.runtime.sendMessage(m).then(show, () => show(null));
for (const id of ["on", "english"]) $(id).onchange = e => send({ type: "set", values: { [id]: e.target.checked } });
send({ type: "state" });
