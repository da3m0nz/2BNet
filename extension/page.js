"use strict";
// Runs in every page before its own scripts.
(() => {
  const bits = self.__bnet || [];
  delete self.__bnet;
  const english = bits.includes("en");
  const zone = Intl.supportedValuesOf("timeZone")[bits.reduce((n, b) => typeof b === "number" ? n | 1 << b : n, 0)];
  if (!zone) return;
  const locale = english ? "en-US" : undefined;

  // A Proxy still looks native to code that inspects the function.
  const wrap = (obj, name, apply) => {
    const d = Object.getOwnPropertyDescriptor(obj, name);
    if (!d || typeof d.value !== "function") return;
    Object.defineProperty(obj, name, { ...d, value: new Proxy(d.value, { apply }) });
  };
  const wrapGetter = (obj, name, value) => {
    const d = Object.getOwnPropertyDescriptor(obj, name);
    if (!d || !d.get) return;
    Object.defineProperty(obj, name, { ...d, get: new Proxy(d.get, { apply(f, self, args) { Reflect.apply(f, self, args); return value; } }) });
  };

  // ---- time zone ----
  const RealDate = Date, RealDTF = Intl.DateTimeFormat;
  const DP = RealDate.prototype;
  const real = {};
  for (const k of Object.getOwnPropertyNames(DP)) if (typeof DP[k] === "function") real[k] = DP[k];
  const call = (k, d, ...a) => Reflect.apply(real[k], d, a);
  const UTC = RealDate.UTC, realParse = RealDate.parse, floor = Math.floor;
  const parts = new RealDTF("en-US", {
    timeZone: zone, calendar: "gregory", numberingSystem: "latn", hourCycle: "h23",
    year: "numeric", month: "numeric", day: "numeric", hour: "numeric", minute: "numeric", second: "numeric",
  });
  const formatParts = RealDTF.prototype.formatToParts;
  const YEAR1 = -62135596800000, LAST = 8.64e15 - 864e5;
  const cache = new Map();
  // offset(t): what to add to UTC to get the zone's clock at the instant t.
  const offset = t => {
    t = Math.min(Math.max(t, YEAR1 + 1728e5), LAST);
    const key = floor(t / 9e5); // zones change only on quarter hours
    let o = cache.get(key);
    if (o === undefined) {
      const at = key * 9e5, v = {};
      for (const p of Reflect.apply(formatParts, parts, [at])) v[p.type] = +p.value;
      const d = new RealDate(0);
      call("setUTCFullYear", d, v.year, v.month - 1, v.day);
      call("setUTCHours", d, v.hour, v.minute, v.second);
      o = call("getTime", d) - at;
      if (cache.size > 5000) cache.clear();
      cache.set(key, o);
    }
    return o;
  };
  // toUTC(l): the instant at which the zone's clock shows l, by the rules of
  // the language: the first one if there are two, moved ahead if there is none.
  const toUTC = l => {
    if (!isFinite(l)) return NaN;
    const before = offset(l - 864e5), after = offset(l + 864e5);
    if (offset(l - before) === before) return l - before;
    if (offset(l - after) === after) return l - after;
    return l - before;
  };
  const shifted = d => { const t = call("getTime", d); return new RealDate(t + (isFinite(t) ? offset(t) : 0)); };

  for (const k of ["FullYear", "Month", "Date", "Day", "Hours", "Minutes", "Seconds", "Milliseconds"]) {
    wrap(DP, "get" + k, (f, self) => call("getUTC" + k, shifted(self)));
    if (k !== "Day") wrap(DP, "set" + k, (f, self, args) => {
      const t = call("getTime", self);
      // Only setting the year revives an invalid date.
      const l = isFinite(t) || k !== "FullYear" ? shifted(self) : new RealDate(0);
      return call("setTime", self, toUTC(call("setUTC" + k, l, ...args)));
    });
  }
  wrap(DP, "getYear", (f, self) => call("getUTCFullYear", shifted(self)) - 1900);
  wrap(DP, "setYear", (f, self, [y]) => {
    y = Number(y);
    const l = isFinite(call("getTime", self)) ? shifted(self) : new RealDate(0);
    const i = Math.trunc(y);
    return call("setTime", self, toUTC(call("setUTCFullYear", l, i >= 0 && i <= 99 ? 1900 + i : y)));
  });
  wrap(DP, "getTimezoneOffset", (f, self) => { const t = call("getTime", self); return isFinite(t) ? -offset(t) / 6e4 || 0 : NaN; });

  const pad = (n, w = 2) => String(n).padStart(w, "0");
  const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const zoneName = new RealDTF(locale, { timeZone: zone, timeZoneName: "long" });
  // Outside 1970 to 2037 the engine takes the name (standard or summer time)
  // from a similar year inside that range.
  const nameTime = t => {
    if (t >= 0 && t <= 2147483647000) return t;
    const d = new RealDate(t), y = call("getUTCFullYear", d);
    const start = new RealDate(0);
    call("setUTCFullYear", start, y, 0, 1);
    const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
    const recent = (leap ? 1956 : 1967) + call("getUTCDay", start) * 12 % 28;
    call("setUTCFullYear", d, 2008 + (recent + 84 - 2008) % 28);
    return call("getTime", d);
  };
  const dateText = d => {
    const l = shifted(d), y = call("getUTCFullYear", l);
    return `${DAYS[call("getUTCDay", l)]} ${MONTHS[call("getUTCMonth", l)]} ${pad(call("getUTCDate", l))} ${y < 0 ? "-" : ""}${pad(Math.abs(y), y < 0 ? 6 : 4)}`;
  };
  const timeText = d => {
    const l = shifted(d), t = call("getTime", d), o = floor(Math.abs(offset(t)) / 6e4);
    const name = Reflect.apply(formatParts, zoneName, [nameTime(t)]).find(p => p.type === "timeZoneName").value;
    return `${pad(call("getUTCHours", l))}:${pad(call("getUTCMinutes", l))}:${pad(call("getUTCSeconds", l))} GMT${offset(t) < 0 ? "-" : "+"}${pad(floor(o / 60))}${pad(o % 60)} (${name})`;
  };
  const text = (d, f) => isFinite(call("getTime", d)) ? f(d) : "Invalid Date";
  const full = d => dateText(d) + " " + timeText(d);
  wrap(DP, "toString", (f, self) => text(self, full));
  wrap(DP, "toDateString", (f, self) => text(self, dateText));
  wrap(DP, "toTimeString", (f, self) => text(self, timeText));

  const zoned = o => {
    if (o === undefined) return { timeZone: zone };
    if (o === null) return o; // lets the original throw
    o = Object(o);
    return o.timeZone === undefined ? Object.create(o, { timeZone: { value: zone, enumerable: true } }) : o;
  };
  const lang = l => l === undefined ? locale : l;
  for (const k of ["toLocaleString", "toLocaleDateString", "toLocaleTimeString"]) {
    wrap(DP, k, (f, self, [l, o]) => Reflect.apply(f, self, [lang(l), zoned(o)]));
  }
  const DTF = new Proxy(RealDTF, {
    apply: (f, self, [l, o]) => Reflect.apply(f, self, [lang(l), zoned(o)]),
    construct: (f, [l, o], target) => Reflect.construct(f, [lang(l), zoned(o)], target === DTF ? f : target),
  });
  Object.defineProperty(RealDTF.prototype, "constructor", { value: DTF, writable: true, enumerable: false, configurable: true });
  Object.defineProperty(Intl, "DateTimeFormat", { value: DTF, writable: true, enumerable: false, configurable: true });

  // Strings without a zone mean local time. The browser reads them in the real
  // zone; the clock it understood is right and only needs to be moved over.
  const absolute = s => /^\s*[+-]?\d{4,6}(-\d\d(-\d\d)?)?\s*$/.test(s) || /\d\s*Z\s*$|\b(GMT|UTC?|[ECMP][SD]T)\b|:\d\d(\.\d+)?\s*([ap]m)?\s*[+-]\d\d:?\d\d/i.test(s);
  const parse = s => {
    s = String(s);
    const t = realParse(s);
    if (!isFinite(t) || absolute(s)) return t;
    const d = new RealDate(t);
    return toUTC(t - call("getTimezoneOffset", d) * 6e4);
  };
  wrap(RealDate, "parse", (f, self, [s]) => parse(s));
  const primitive = v => {
    if (typeof v !== "object" || v === null) return v;
    try { return call("getTime", v); } catch { /* not a Date */ }
    if (typeof v[Symbol.toPrimitive] === "function") return v[Symbol.toPrimitive]("default");
    const x = v.valueOf();
    return typeof x === "object" ? v.toString() : x;
  };
  const FakeDate = new Proxy(RealDate, {
    apply: () => full(new RealDate()),
    construct(f, args, target) {
      if (target === FakeDate) target = f;
      if (args.length === 0) return Reflect.construct(f, [], target);
      if (args.length === 1) {
        const v = primitive(args[0]);
        return Reflect.construct(f, [typeof v === "string" ? parse(v) : v], target);
      }
      return Reflect.construct(f, [toUTC(UTC(...args))], target);
    },
  });
  Object.defineProperty(DP, "constructor", { value: FakeDate, writable: true, enumerable: false, configurable: true });
  Object.defineProperty(self, "Date", { value: FakeDate, writable: true, enumerable: false, configurable: true });

  if (self.Temporal?.Now) {
    const now = Temporal.Now;
    wrap(now, "timeZoneId", () => zone);
    for (const k of ["zonedDateTimeISO", "plainDateTimeISO", "plainDateISO", "plainTimeISO"]) {
      wrap(now, k, (f, self, [z = zone]) => Reflect.apply(f, self, [z]));
    }
  }

  // ---- language ----
  if (english) {
    wrapGetter(Navigator.prototype, "language", "en-US");
    wrapGetter(Navigator.prototype, "languages", Object.freeze(["en-US", "en"]));
    for (const k of ["NumberFormat", "Collator", "PluralRules", "RelativeTimeFormat", "ListFormat", "Segmenter", "DurationFormat"]) {
      const C = Intl[k];
      if (!C) continue;
      const P = new Proxy(C, {
        apply: (f, self, [l, ...a]) => Reflect.apply(f, self, [lang(l), ...a]),
        construct: (f, [l, ...a], target) => Reflect.construct(f, [lang(l), ...a], target === P ? f : target),
      });
      Object.defineProperty(C.prototype, "constructor", { value: P, writable: true, enumerable: false, configurable: true });
      Object.defineProperty(Intl, k, { value: P, writable: true, enumerable: false, configurable: true });
    }
    for (const C of [Number, BigInt]) wrap(C.prototype, "toLocaleString", (f, self, [l, o]) => Reflect.apply(f, self, [lang(l), o]));
  }

  // ---- location ----
  // No permission question: the answer is what the IP already tells every site.
  // The real location is never read, not even as a fallback.
  if (!self.Geolocation || !isSecureContext) return; // the original refuses by itself
  const allowed = () => !document.featurePolicy || document.featurePolicy.allowsFeature("geolocation");
  const waiting = new Map();
  const dispatch = self.dispatchEvent.bind(self), Custom = CustomEvent, readJSON = JSON.parse;
  let last = 0;
  self.addEventListener("2bnet-here", e => {
    const { id, p } = readJSON(e.detail);
    const done = waiting.get(id);
    waiting.delete(id);
    if (done) done(p);
  });
  const where = () => new Promise(done => {
    const id = ++last;
    waiting.set(id, done);
    dispatch(new Custom("2bnet-where", { detail: id }));
    setTimeout(() => { if (waiting.delete(id)) done(null); }, 25000);
  });
  const make = (proto, values) => {
    const o = Object.create(proto);
    for (const k in values) Object.defineProperty(o, k, { value: values[k], enumerable: true });
    return o;
  };
  const answer = async (ok, fail) => {
    const p = await where();
    if (!p) {
      if (typeof fail === "function") fail(make(GeolocationPositionError.prototype, { code: 2, message: "" }));
      return;
    }
    const coords = make(GeolocationCoordinates.prototype, {
      latitude: p.lat, longitude: p.lon, accuracy: 100, altitude: null, altitudeAccuracy: null, heading: null, speed: null,
    });
    ok(make(GeolocationPosition.prototype, { coords, timestamp: RealDate.now() }));
  };
  const G = Geolocation.prototype;
  const watches = new Map();
  let watch = 0;
  wrap(G, "getCurrentPosition", (f, self, args) => {
    if (typeof args[0] !== "function" || !allowed()) return Reflect.apply(f, self, args);
    answer(args[0], args[1]);
  });
  wrap(G, "watchPosition", (f, self, args) => {
    if (typeof args[0] !== "function" || !allowed()) return Reflect.apply(f, self, args);
    const id = ++watch;
    const run = () => answer(p => watches.has(id) && args[0](p), e => watches.has(id) && typeof args[1] === "function" && args[1](e));
    watches.set(id, setInterval(run, 60000));
    run();
    return id;
  });
  wrap(G, "clearWatch", (f, self, args) => {
    if (!watches.has(args[0])) return Reflect.apply(f, self, args);
    clearInterval(watches.get(args[0]));
    watches.delete(args[0]);
  });
})();
