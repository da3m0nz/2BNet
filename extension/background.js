"use strict";
// Finds out where the current public IP is, and prepares every page to report
// that place's time zone and location. With 2BNet connected, that is the server.

const TRACE = "https://1.1.1.1/cdn-cgi/trace";
// Tried in this order. Each sees only the public IP, like any website.
const SERVICES = [
  ["https://get.geojs.io/v1/ip/geo.json", d => ({ ip: d.ip, lat: d.latitude, lon: d.longitude, tz: d.timezone, city: d.city, country: d.country_code })],
  ["https://ipwho.is/", d => ({ ip: d.ip, lat: d.latitude, lon: d.longitude, tz: d.timezone?.id, city: d.city, country: d.country_code })],
  ["https://ipapi.co/json/", d => ({ ip: d.ip, lat: d.latitude, lon: d.longitude, tz: d.timezone, city: d.city, country: d.country_code })],
];
const SCRIPT_ID = "2bnet";

const get = async () => ({ on: true, english: false, place: null, ...await chrome.storage.local.get(["on", "english", "place"]) });
const load = url => fetch(url, { cache: "no-store", credentials: "omit", signal: AbortSignal.timeout(8000) });

async function publicIP() {
  const t = await (await load(TRACE)).text();
  const ip = /^ip=(.+)$/m.exec(t);
  if (!ip) throw new Error("no ip");
  return ip[1];
}

const validZone = tz => { try { new Intl.DateTimeFormat("en", { timeZone: tz }); return Boolean(tz); } catch { return false; } };

async function locate() {
  for (const [url, read] of SERVICES) {
    try {
      const r = await load(url);
      if (!r.ok) continue;
      const p = read(await r.json());
      p.lat = Number(p.lat); p.lon = Number(p.lon);
      const there = p.lat || p.lon;
      if (p.ip && there && Math.abs(p.lat) <= 90 && Math.abs(p.lon) <= 180 && validZone(p.tz)) return p;
    } catch { /* next one */ }
  }
  throw new Error("no location");
}

// The place of the IP in use right now. Never an older one: that could be the
// real place, from before the tunnel came up.
let running = null;
function refresh() {
  running ??= (async () => {
    const s = await get();
    const ip = await publicIP();
    if (s.place?.ip === ip) return s.place;
    const place = await locate();
    await chrome.storage.local.set({ place });
    await apply();
    return place;
  })().finally(() => { running = null; });
  return running;
}

// Page scripts must know the time zone before the page's own first script, and
// there is no way to pass them a value in time. But which files run can be
// chosen, so the zone's position in the browser's own list is sent in binary.
function zoneFiles(tz) {
  const zones = Intl.supportedValuesOf("timeZone");
  let i = zones.indexOf(new Intl.DateTimeFormat("en", { timeZone: tz }).resolvedOptions().timeZone);
  if (i < 0) { // a name outside the list, such as UTC: take one with the same clock
    const clock = z => [0, 182].map(d => new Intl.DateTimeFormat("en", { timeZone: z, dateStyle: "short", timeStyle: "short" }).format(Date.now() + d * 864e5)).join();
    const want = clock(tz);
    i = zones.findIndex(z => clock(z) === want);
  }
  const files = [];
  for (let b = 0; b < 9; b++) if (i >> b & 1) files.push(`bits/${b}.js`);
  return files;
}

let applying = Promise.resolve();
function apply() {
  applying = applying.catch(() => {}).then(async () => {
    const s = await get();
    const old = await chrome.scripting.getRegisteredContentScripts();
    if (old.length) await chrome.scripting.unregisterContentScripts({ ids: old.map(x => x.id) });
    const english = s.on && s.english;
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: [1],
      addRules: english ? [{
        id: 1, action: { type: "modifyHeaders", requestHeaders: [{ header: "accept-language", operation: "set", value: "en-US,en;q=0.9" }] },
        condition: { resourceTypes: Object.values(chrome.declarativeNetRequest.ResourceType) },
      }] : [],
    });
    if (!s.on || !s.place) return;
    const common = { matches: ["<all_urls>"], allFrames: true, matchOriginAsFallback: true, runAt: "document_start", persistAcrossSessions: true };
    await chrome.scripting.registerContentScripts([
      { ...common, id: SCRIPT_ID + "-bridge", js: ["bridge.js"], world: "ISOLATED" },
      { ...common, id: SCRIPT_ID, js: [...zoneFiles(s.place.tz), ...(english ? ["bits/en.js"] : []), "page.js"], world: "MAIN" },
    ]);
  });
  return applying;
}

chrome.runtime.onMessage.addListener((m, _, reply) => {
  (async () => {
    if (m.type === "where") { // a page asked for the location
      const s = await get();
      if (!s.on) throw new Error("off");
      const p = await refresh();
      return { lat: p.lat, lon: p.lon };
    }
    if (m.type === "set") {
      await chrome.storage.local.set(m.values);
      await apply();
    }
    const s = await get();
    let error = false;
    if (s.on) await refresh().catch(() => { error = true; });
    return { ...await get(), error };
  })().then(reply, () => reply(null));
  return true;
});

const tick = async () => { if ((await get()).on) await refresh().catch(() => {}); };
chrome.runtime.onInstalled.addListener(async () => { await apply(); tick(); });
chrome.runtime.onStartup.addListener(tick);
chrome.alarms.create("ip", { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener(tick);
