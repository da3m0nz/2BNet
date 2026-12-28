// Loads the extension into a real Chromium on a computer in Tehran and compares
// what pages see with a browser that really is in the server's time zone.
// Run: node test/extension.js   (needs the playwright package and openssl)
"use strict";
process.env.TZ = "Asia/Tehran";
const { chromium } = require("playwright");
const { execFileSync } = require("child_process");
const fs = require("fs"), os = require("os"), path = require("path"), https = require("https");
const assert = require("assert");

const EXT = path.join(__dirname, "..", "extension");
const T = fs.mkdtempSync(path.join(os.tmpdir(), "bnet-ext-"));
let place = { ip: "203.0.113.80", latitude: "52.37", longitude: "4.89", timezone: "Europe/Amsterdam", city: "Amsterdam", country_code: "NL" };
let first = "up", lookups = 0, seenLang = "";

// Everything a page can ask about time, as one big value.
const probe = () => {
  const out = [], add = (k, f) => { let v; try { v = f(); } catch (e) { v = e.name; } out.push([k, v instanceof Date ? v.getTime() : v]); };
  const times = [0, -1, 1, 951782400000, 1711846799999, 1711846800000, 1729990800000, 1729994400000, 1774746000000, 1e12, -1e12, -5e12, -4e13, 4e12, 8.64e15 - 3e8, NaN];
  let seed = 7;
  for (let i = 0; i < 400; i++) { seed = seed * 48271 % 2147483647; times.push(Math.floor((seed / 2147483647 - 0.45) * 6e12)); }
  const G = ["FullYear", "Month", "Date", "Day", "Hours", "Minutes", "Seconds", "Milliseconds"];
  for (const t of times) {
    const d = new Date(t);
    add("get " + t, () => [...G.map(g => d["get" + g]()), d.getTimezoneOffset(), d.getYear()].join());
    add("str " + t, () => [d + "", d.toDateString(), d.toTimeString(), d.toUTCString(), d.toJSON()].join("|"));
    add("loc " + t, () => [d.toLocaleString(), d.toLocaleDateString("de"), d.toLocaleTimeString("en", { timeStyle: "short" }), d.toLocaleString("en", { timeZone: "Asia/Tokyo" })].join("|"));
    for (const [k, a] of [["Hours", [2, 30]], ["Hours", [25]], ["Month", [2, 31]], ["Date", [0]], ["Minutes", [-5, 3, 1]], ["Seconds", [70]], ["Milliseconds", [-1]], ["FullYear", [2024, 2, 31]], ["FullYear", [2023]]])
      add(`set${k} ${a} ${t}`, () => { const c = new Date(t); return [c["set" + k](...a), c.getTime()].join(); });
    add("ctor " + t, () => new Date(d.getFullYear(), d.getMonth(), d.getDate(), d.getHours(), d.getMinutes(), 5, 6));
    add("round " + t, () => Date.parse(d.toString()));
  }
  for (const s of ["2024-03-31", "2024-03", "2024", "2024-03-31T02:30", "2024-03-31T02:30:00.5", "2024-10-27T02:30:00", "2024-10-27T02:30:00Z", "2024-10-27T02:30:00+05:30", "2024-10-27 02:30", "2024/10/27 02:30",
    "Oct 27 2024 02:30", "27 October 2024", "10/27/2024", "1-2-2026", "Sun, 27 Oct 2024 02:30:00 GMT", "Oct 27 2024 02:30 EST", "Oct 27 2024 2:30 PM", "Oct 27 2024 2:30 PM -0700", "nonsense", "", "Z", "2024-10-27T02:30:00 +0100", "Mon Jan 01 2024 10:00:00 GMT+0300 (X)", "Dec 25, 1995"])
    { add("parse " + s, () => Date.parse(s)); add("new " + s, () => new Date(s)); }
  for (const a of [[2024, 2, 31, 2, 30], [2024, 9, 27, 2, 30], [99, 0], [100, 0], [2024, 12], [2024, 0, 1, 0, 0, 0, 1e7], [NaN, 1], [1800, 5, 5], ["2024", "3"]]) add("args " + a, () => new Date(...a));
  add("null", () => new Date(null)); add("undef", () => new Date(undefined)); add("true", () => new Date(true));
  add("copy", () => new Date(new Date(5))); add("obj", () => new Date({ valueOf: () => 12 })); add("strobj", () => new Date({ toString: () => "2024-06-01T00:00" }));
  add("zone", () => Intl.DateTimeFormat().resolvedOptions().timeZone);
  add("zone2", () => new Intl.DateTimeFormat("fr", { dateStyle: "full", timeStyle: "full" }).format(1e12));
  add("keep", () => new Intl.DateTimeFormat("en", { timeZone: "Asia/Tokyo", timeStyle: "long" }).format(1e12));
  add("dtf null", () => new Intl.DateTimeFormat("en", null));
  add("temporal", () => self.Temporal ? Temporal.Now.timeZoneId() + Temporal.Now.zonedDateTimeISO().timeZoneId : "none");
  add("temporal diff", () => self.Temporal ? Math.abs(Temporal.Now.plainDateTimeISO().hour - new Date().getHours()) % 23 : 0);
  add("native", () => [Date, Date.parse, Date.prototype.getHours, Intl.DateTimeFormat, Date.prototype.toString].map(f => /\[native code\]/.test(Function.prototype.toString.call(f))).join());
  add("shape", () => [Date.length, Date.name, Date.prototype.constructor === Date, new Date() instanceof Date, Object.prototype.toString.call(new Date()), typeof Date(), new Intl.DateTimeFormat() instanceof Intl.DateTimeFormat, Date.prototype.setHours.length].join());
  add("subclass", () => { class D extends Date { x() { return this.getHours(); } } const d = new D(1e12); return [d instanceof D, d.x()].join(); });
  add("leftovers", () => String(self.__bnet));
  return out;
};
const ask = () => new Promise(r => navigator.geolocation.getCurrentPosition(p => r([p.coords.latitude, p.coords.longitude, p instanceof GeolocationPosition, typeof p.timestamp].join()), e => r("error " + e.code)));

(async () => {
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", T + "/k", "-out", T + "/c", "-days", "2", "-subj", "/CN=test"], { stdio: "ignore" });
  const server = https.createServer({ key: fs.readFileSync(T + "/k"), cert: fs.readFileSync(T + "/c") }, (q, r) => {
    const h = q.headers.host.split(":")[0];
    if (q.url === "/cdn-cgi/trace") return r.end(`fl=1\nip=${place.ip}\nloc=XX\n`);
    if (h === "get.geojs.io") { lookups++; if (first === "down") { r.statusCode = 500; return r.end(); } return r.end(JSON.stringify(place)); }
    if (h === "ipwho.is") return r.end(JSON.stringify({ ...place, latitude: +place.latitude, longitude: +place.longitude, timezone: { id: place.timezone } }));
    if (h === "ipapi.co") return r.destroy();
    seenLang = q.headers["accept-language"] || "";
    r.setHeader("content-type", "text/html");
    r.end(`<script>window.early=[Intl.DateTimeFormat().resolvedOptions().timeZone,new Date(0).getHours()].join()</script><iframe src="about:blank"></iframe><iframe srcdoc="<script>parent.inner=Intl.DateTimeFormat().resolvedOptions().timeZone</script>"></iframe>`);
  }).listen(0, "127.0.0.1");
  await new Promise(r => server.on("listening", r));
  const args = ["--no-proxy-server", "--ignore-certificate-errors", `--host-resolver-rules=MAP * 127.0.0.1:${server.address().port}`];
  const ctx = await chromium.launchPersistentContext(T + "/profile", { channel: "chromium", headless: true, ignoreHTTPSErrors: true,
    args: [...args, `--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`] });
  const sw = ctx.serviceWorkers()[0] || await ctx.waitForEvent("serviceworker");
  const until = async (what, f) => { for (let i = 0; i < 100; i++) { if (await f()) return; await new Promise(r => setTimeout(r, 100)); } throw new Error("timeout: " + what); };
  const ready = tz => until("registered " + tz, () => sw.evaluate(async tz => { const s = await chrome.storage.local.get("place"); return s.place?.tz === tz && (await chrome.scripting.getRegisteredContentScripts()).length === 2; }, tz));
  const id = sw.url().split("/")[2];
  const page = await ctx.newPage();
  page.on("pageerror", e => { console.log("page error:", e.message); process.exitCode = 1; });
  const pass = t => console.log("ok   " + t);

  const browser = await chromium.launch({ channel: "chromium", args });
  const compare = async tz => {
    const c = await browser.newContext({ timezoneId: tz, ignoreHTTPSErrors: true, locale: "en-US" });
    const p = await c.newPage();
    await p.goto("https://site.test/"); await page.goto("https://site.test/");
    const [want, got] = [await p.evaluate(probe), await page.evaluate(probe)];
    const bad = want.filter((w, i) => !Object.is(JSON.stringify(w), JSON.stringify(got[i]))).map(w => ({ what: w[0], want: w[1], got: got.find(g => g[0] === w[0])[1] }));
    // Known difference: this zone's written name before 1981. Its clock is right.
    const known = b => tz === "Australia/Lord_Howe" && b.what.startsWith("str ") && b.what.slice(4) < 352e9;
    if (!bad.every(known)) { console.log(bad.slice(0, 12)); throw new Error(`${tz}: ${bad.length} of ${want.length} answers differ`); }
    pass(`${tz}: ${want.length - bad.length} of ${want.length} answers about time match a browser that is really there`);
    await c.close();
  };
  const move = async (ip, tz) => { place = { ...place, ip, timezone: tz }; await sw.evaluate(() => refresh()); await ready(tz); };

  await ready("Europe/Amsterdam");
  await page.goto("https://site.test/");
  assert.equal(await page.evaluate(() => early), "Europe/Amsterdam,1"); pass("the page's first script already sees the server's time zone");
  await until("frames", () => page.evaluate(() => window.inner));
  assert.equal(await page.evaluate(() => inner), "Europe/Amsterdam");
  assert.equal(await page.evaluate(() => frames[0].Intl.DateTimeFormat().resolvedOptions().timeZone), "Europe/Amsterdam"); pass("frames see it too");
  await compare("Europe/Amsterdam");
  assert.equal(await page.evaluate(ask), "52.37,4.89,true,number"); pass("location is the server's city");

  // The IP changes and nobody told the extension: the next answer must be new.
  place = { ...place, ip: "203.0.113.81", latitude: "40.7", longitude: "-74", timezone: "America/New_York" };
  assert.equal(await page.evaluate(ask), "40.7,-74,true,number"); pass("after an IP change, no answer uses the old place");
  await ready("America/New_York"); await compare("America/New_York");
  await move("203.0.113.82", "Asia/Kolkata"); await compare("Asia/Kolkata");
  await move("203.0.113.83", "Australia/Lord_Howe"); await compare("Australia/Lord_Howe");
  first = "down"; await move("203.0.113.84", "Europe/Helsinki"); pass("a second service is used when the first fails");
  const n = lookups; await sw.evaluate(() => refresh()); assert.equal(lookups, n); pass("an unchanged IP is not looked up again");

  // English
  const popup = await ctx.newPage();
  popup.on("pageerror", e => { console.log("popup error:", e.message); process.exitCode = 1; });
  await popup.setViewportSize({ width: 300, height: 290 });
  await popup.goto(`chrome-extension://${id}/popup.html`);
  await until("popup", () => popup.evaluate(() => document.getElementById("tz").textContent === "Europe/Helsinki"));
  if (process.argv[2]) await popup.screenshot({ path: process.argv[2] });
  await popup.click("#english");
  await until("english", async () => { await page.goto("https://site.test/"); return seenLang === "en-US,en;q=0.9"; });
  assert.equal(await page.evaluate(() => [navigator.language, navigator.languages.join(), new Intl.NumberFormat().resolvedOptions().locale, new Intl.DateTimeFormat().resolvedOptions().locale].join("|")), "en-US|en-US,en|en-US|en-US"); pass("language is English in headers and scripts");

  // No way back to the real place
  await popup.click("#on");
  await until("off", () => sw.evaluate(async () => !(await chrome.scripting.getRegisteredContentScripts()).length));
  assert.match(await page.evaluate(ask), /^error/); pass("switched off with a page still open: no location rather than a stale one");
  await page.goto("https://site.test/");
  assert.equal(await page.evaluate(() => early.split(",")[0]), "Asia/Tehran"); pass("switched off: pages are left alone");
  await ctx.close(); await browser.close(); server.close(); fs.rmSync(T, { recursive: true });
  if (!process.exitCode) console.log("all passed");
})().catch(e => { console.error("FAIL", e.message); process.exit(1); });
