// Forge Screen — a Playwright computer screen for AI agents.
// Sessions hold a real Chromium page; agents view screenshots, click, type,
// scroll and run scripted tests. Secret-gated; SSRF-guarded.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import dns from "node:dns/promises";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const DIR = path.dirname(fileURLToPath(import.meta.url));
const PORT = parseInt(process.env.PORT || "8790", 10);
const HOST = process.env.HOST || "127.0.0.1";
const CHROME_CANDIDATE = process.env.CHROME_PATH || path.join(process.env.HOME || "/root", ".cache/ms-playwright/chromium-1254/chrome-linux64/chrome");
const CHROME = fs.existsSync(CHROME_CANDIDATE) ? CHROME_CANDIDATE : undefined;
const PROXY = process.env.SCREEN_PROXY || "";
const MAX_SESSIONS = parseInt(process.env.MAX_SESSIONS || "3", 10);
const IDLE_TTL_MS = 10 * 60 * 1000;

// --- secret ---
const secretPath = path.join(DIR, "secret.txt");
if (!fs.existsSync(secretPath)) {
  fs.writeFileSync(secretPath, crypto.randomBytes(32).toString("hex"), { mode: 0o600 });
}
const SECRET = (process.env.SCREEN_SECRET || fs.readFileSync(secretPath, "utf8")).trim();
function authed(req) {
  const got = req.headers["x-screen-secret"] || "";
  const a = Buffer.from(got), b = Buffer.from(SECRET);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// --- SSRF guard ---
const dnsCache = new Map();
function ipBlocked(ip) {
  if (!ip) return true;
  const v4 = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  const low = ip.toLowerCase();
  return low === "::1" || low.startsWith("fe80:") || low.startsWith("fc") || low.startsWith("fd") || low.startsWith("::ffff:127.") || low.startsWith("::ffff:10.") || low.startsWith("::ffff:192.168.");
}
function isSandboxSynthetic(ip) {
  // Muse sandbox DNS maps public hosts to 198.18.0.0/15 + fd8b::/16 NAT
  // addresses. Those are public-equivalent, not private targets.
  return ip.startsWith("198.18.") || ip.startsWith("198.19.") || ip.toLowerCase().startsWith("fd8b:");
}
async function hostBlocked(host) {
  const h = host.toLowerCase();
  if (h === "localhost" || h.endsWith(".local") || h.endsWith(".internal") || h === "metadata.google.internal") return true;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h) || h.includes(":")) return ipBlocked(h);
  const cached = dnsCache.get(h);
  if (cached && Date.now() - cached.at < 5 * 60 * 1000) return cached.blocked;
  let blocked = true;
  try {
    const resolver = new dns.Resolver();
    const [v4, v6] = await Promise.allSettled([resolver.resolve4(h), resolver.resolve6(h)]);
    const addrs = [
      ...(v4.status === "fulfilled" ? v4.value : []),
      ...(v6.status === "fulfilled" ? v6.value : []),
    ];
    const real = addrs.filter((a) => !isSandboxSynthetic(a));
    blocked = addrs.length === 0 || real.some((a) => ipBlocked(a));
  } catch { blocked = true; }
  dnsCache.set(h, { blocked, at: Date.now() });
  return blocked;
}
async function assertUrlAllowed(raw) {
  let u;
  try { u = new URL(raw); } catch { throw httpErr(400, "Invalid URL"); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw httpErr(400, "Only http/https URLs are allowed");
  if (await hostBlocked(u.hostname)) throw httpErr(403, "URL resolves to a private or blocked address");
  return u.toString();
}

// --- browser ---
let browser = null;
async function getBrowser() {
  if (browser && browser.isConnected()) return browser;
  browser = await chromium.launch({
    executablePath: CHROME,
    args: ["--no-sandbox", "--disable-dev-shm-usage", "--disable-background-timer-throttling",
      "--disable-backgrounding-occluded-windows", "--disable-renderer-backgrounding",
      "--disable-features=IntensiveWakeUpThrottling", "--mute-audio"],
    proxy: PROXY ? { server: PROXY } : undefined,
  });
  return browser;
}

// --- sessions ---
const sessions = new Map();
function httpErr(status, message) { const e = new Error(message); e.status = status; return e; }

async function newSession(width, height, timezone = "America/New_York") {
  if (sessions.size >= MAX_SESSIONS) {
    // evict oldest idle
    const sorted = [...sessions.entries()].sort((a, b) => a[1].lastUsed - b[1].lastUsed);
    await closeSession(sorted[0][0]);
  }
  const b = await getBrowser();
  const ctx = await b.newContext({
    viewport: { width, height }, deviceScaleFactor: 1.25, isMobile: width < 600, hasTouch: width < 600, timezoneId: timezone, locale: "en-US",
    ignoreHTTPSErrors: true,
    userAgent: "Mozilla/5.0 (Linux; Android 14; Pixel 6 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36 ForgeScreen/1.0",
  });
  const page = await ctx.newPage();
  const s = { id: crypto.randomBytes(8).toString("hex"), ctx, page, width, height, created: Date.now(), lastUsed: Date.now(), consoleErrors: [], refs: new Map(), chain: Promise.resolve() };
  page.on("console", (m) => { if (m.type() === "error") s.consoleErrors.push(m.text().slice(0, 300)); });
  page.on("pageerror", (e) => s.consoleErrors.push(String(e).slice(0, 300)));
  await page.route("**/*", async (route) => {
    try {
      const u = new URL(route.request().url());
      if ((u.protocol === "http:" || u.protocol === "https:") && await hostBlocked(u.hostname)) return route.abort();
    } catch {}
    return route.continue();
  });
  sessions.set(s.id, s);
  return s;
}
async function closeSession(id) {
  const s = sessions.get(id);
  if (!s) return false;
  sessions.delete(id);
  try { await s.ctx.close(); } catch {}
  return true;
}
function getSession(id) {
  const s = sessions.get(id);
  if (!s) throw httpErr(404, "Session not found or expired. Open a new screen with forge_screen_open.");
  s.lastUsed = Date.now();
  return s;
}
setInterval(async () => {
  const now = Date.now();
  for (const [id, s] of sessions) if (now - s.lastUsed > IDLE_TTL_MS) await closeSession(id);
}, 60000);

// serialize actions per session
function run(s, fn) {
  const p = s.chain.then(fn, fn);
  s.chain = p.catch(() => {});
  return p;
}

async function snapshotElements(s) {
  const els = await s.page.evaluate(() => {
    const out = [];
    const seen = new Set();
    const nodes = document.querySelectorAll('a, button, input, select, textarea, summary, [role="button"], [role="link"], [role="tab"], [onclick]');
    function selectorFor(el) {
      if (el.id) return "#" + CSS.escape(el.id);
      const parts = [];
      let cur = el;
      while (cur && cur !== document.body && parts.length < 5) {
        let part = cur.tagName.toLowerCase();
        const parent = cur.parentElement;
        if (parent) {
          const sibs = [...parent.children].filter((c) => c.tagName === cur.tagName);
          if (sibs.length > 1) part += ":nth-of-type(" + (sibs.indexOf(cur) + 1) + ")";
        }
        parts.unshift(part);
        cur = parent;
      }
      return parts.join(" > ");
    }
    for (const el of nodes) {
      if (out.length >= 80) break;
      const r = el.getBoundingClientRect();
      const style = getComputedStyle(el);
      if (r.width === 0 || r.height === 0 || style.visibility === "hidden" || style.display === "none") continue;
      const sel = selectorFor(el);
      if (seen.has(sel)) continue;
      seen.add(sel);
      const text = (el.innerText || el.value || el.placeholder || el.getAttribute("aria-label") || el.title || "").trim().replace(/\s+/g, " ").slice(0, 90);
      out.push({ tag: el.tagName.toLowerCase(), type: el.type || "", text, selector: sel,
        x: Math.round(r.x + r.width / 2), y: Math.round(r.y + r.height / 2), w: Math.round(r.width), h: Math.round(r.height),
        href: el.href || "" });
    }
    return out;
  });
  s.refs = new Map();
  return els.map((e, i) => {
    const ref = "e" + (i + 1);
    s.refs.set(ref, e);
    return { ref, ...e };
  });
}

async function statePayload(s, withShot = true) {
  const title = await s.page.title().catch(() => "");
  const url = s.page.url();
  const text = await s.page.evaluate(() => (document.body?.innerText || "").slice(0, 4000)).catch(() => "");
  const elements = await snapshotElements(s).catch(() => []);
  let screenshot = null, mime = "image/png";
  if (withShot) {
    let buf = await s.page.screenshot({ type: "png" }).catch(() => null);
    if (buf && buf.length > 220000) { buf = await s.page.screenshot({ type: "jpeg", quality: 74 }).catch(() => buf); mime = "image/jpeg"; }
    if (buf && buf.length > 380000) { buf = await s.page.screenshot({ type: "jpeg", quality: 55 }).catch(() => buf); mime = "image/jpeg"; }
    if (buf) screenshot = buf.toString("base64");
  }
  return { session_id: s.id, url, title, viewport: { width: s.width, height: s.height },
    screenshot_b64: screenshot, screenshot_mime: mime, text_excerpt: text,
    elements, console_errors: s.consoleErrors.slice(-10) };
}

async function resolveTarget(s, body) {
  if (body.ref && s.refs.has(body.ref)) return s.refs.get(body.ref);
  if (body.selector) return { selector: body.selector, x: body.x, y: body.y };
  if (typeof body.x === "number" && typeof body.y === "number") return { x: body.x, y: body.y };
  throw httpErr(400, "Provide ref (from elements), selector, or x/y coordinates");
}

async function doClick(s, body) {
  const t = await resolveTarget(s, body);
  let via = "selector";
  try {
    if (t.selector) await s.page.click(t.selector, { timeout: 6000 });
    else throw new Error("no selector");
  } catch {
    if (typeof t.x === "number" && typeof t.y === "number") { await s.page.mouse.click(t.x, t.y); via = "coordinates"; }
    else throw httpErr(422, "Could not click target — element may have moved. Take a fresh view and retry with its new ref.");
  }
  await s.page.waitForTimeout(900);
  return via;
}
async function doType(s, body) {
  const t = await resolveTarget(s, body);
  const text = String(body.text ?? "");
  if (t.selector) {
    await s.page.click(t.selector, { timeout: 6000 }).catch(() => {});
    await s.page.fill(t.selector, text, { timeout: 6000 }).catch(async () => {
      await s.page.type(t.selector, text, { delay: 15 });
    });
  } else if (typeof t.x === "number") {
    await s.page.mouse.click(t.x, t.y);
    await s.page.keyboard.type(text, { delay: 15 });
  } else throw httpErr(400, "Type needs ref or selector");
  if (body.submit) await s.page.keyboard.press("Enter");
  await s.page.waitForTimeout(800);
}

// --- test runner ---
async function runTest(body) {
  const url = await assertUrlAllowed(body.url);
  const width = clampInt(body.width, 390, 240, 1920), height = clampInt(body.height, 844, 320, 1400);
  const s = await newSession(width, height, body.timezone || "America/New_York");
  const results = [];
  try {
    await s.page.goto(url, { waitUntil: "domcontentloaded", timeout: 45000 });
    await s.page.waitForTimeout(clampInt(body.wait_ms, 1500, 0, 15000));
    results.push({ step: "open " + url, ok: true, detail: "title: " + (await s.page.title().catch(() => "")) });
    await snapshotElements(s);
    for (const [i, step] of (body.steps || []).entries()) {
      const label = `step ${i + 1}: ${step.action}${step.ref ? " " + step.ref : ""}${step.selector ? " " + step.selector : ""}${step.text ? " '" + String(step.text).slice(0, 40) + "'" : ""}`;
      try {
        if (step.action === "click") await doClick(s, step);
        else if (step.action === "type") await doType(s, step);
        else if (step.action === "scroll") { await s.page.mouse.wheel(0, (step.direction === "up" ? -1 : 1) * clampInt(step.amount, 600, 50, 5000)); await s.page.waitForTimeout(600); }
        else if (step.action === "wait") await s.page.waitForTimeout(clampInt(step.ms, 1000, 0, 15000));
        else if (step.action === "wait_text") await s.page.waitForFunction((t) => document.body.innerText.includes(t), String(step.text || ""), { timeout: 10000 });
        else throw new Error("unknown action " + step.action);
        await snapshotElements(s);
        results.push({ step: label, ok: true, detail: "url: " + s.page.url() });
      } catch (e) {
        results.push({ step: label, ok: false, detail: String(e.message || e).slice(0, 300) });
      }
    }
    for (const [i, a] of (body.assertions || []).entries()) {
      const label = `assert ${i + 1}: ${a.type} '${String(a.value || "").slice(0, 60)}'`;
      try {
        let ok = false, detail = "";
        if (a.type === "text_visible") { ok = await s.page.evaluate((t) => document.body.innerText.includes(t), String(a.value)); detail = ok ? "text present" : "text NOT found on page"; }
        else if (a.type === "text_absent") { ok = !(await s.page.evaluate((t) => document.body.innerText.includes(t), String(a.value))); detail = ok ? "text absent" : "text unexpectedly present"; }
        else if (a.type === "url_contains") { ok = s.page.url().includes(String(a.value)); detail = "url: " + s.page.url(); }
        else if (a.type === "element_exists") { ok = (await s.page.locator(String(a.value)).count()) > 0; detail = ok ? "element found" : "element not found"; }
        else if (a.type === "no_console_errors") { ok = s.consoleErrors.length === 0; detail = ok ? "clean" : s.consoleErrors.slice(0, 3).join(" | "); }
        else throw new Error("unknown assertion " + a.type);
        results.push({ step: label, ok, detail });
      } catch (e) { results.push({ step: label, ok: false, detail: String(e.message || e).slice(0, 300) }); }
    }
    const state = await statePayload(s, true);
    return { pass: results.every((r) => r.ok), results, ...state };
  } finally {
    await closeSession(s.id);
  }
}

function clampInt(v, dflt, min, max) {
  const n = parseInt(v, 10);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : dflt;
}

// --- http ---
function send(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) });
  res.end(body);
}
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  if (url.pathname === "/health") return send(res, 200, { ok: true, service: "forge-screen", sessions: sessions.size });
  if (!authed(req)) return send(res, 401, { error: "unauthorized", message: "Bad or missing screen secret" });
  let body = {};
  if (req.method === "POST") {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    try { body = JSON.parse(Buffer.concat(chunks).toString() || "{}"); } catch { return send(res, 400, { error: "bad_json" }); }
  }
  try {
    if (url.pathname === "/open") {
      const target = await assertUrlAllowed(body.url);
      const s = await newSession(clampInt(body.width, 390, 240, 1920), clampInt(body.height, 844, 320, 1400), body.timezone || "America/New_York");
      await s.page.goto(target, { waitUntil: "domcontentloaded", timeout: 45000 });
      await s.page.waitForTimeout(clampInt(body.wait_ms, 1500, 0, 15000));
      return send(res, 200, await statePayload(s));
    }
    if (url.pathname === "/screenshot") {
      const target = await assertUrlAllowed(body.url);
      const s = await newSession(clampInt(body.width, 390, 240, 1920), clampInt(body.height, 844, 320, 1400), body.timezone || "America/New_York");
      try {
        await s.page.goto(target, { waitUntil: "domcontentloaded", timeout: 45000 });
        await s.page.waitForTimeout(clampInt(body.wait_ms, 1500, 0, 15000));
        if (body.full_page) {
          const buf = await s.page.screenshot({ type: "png", fullPage: true });
          const st = await statePayload(s, false);
          return send(res, 200, { ...st, screenshot_b64: buf.toString("base64"), screenshot_mime: "image/png" });
        }
        return send(res, 200, await statePayload(s));
      } finally { await closeSession(s.id); }
    }
    if (url.pathname === "/test") return send(res, 200, await runTest(body));
    const s = getSession(body.session_id);
    if (url.pathname === "/view") return send(res, 200, await run(s, () => statePayload(s)));
    if (url.pathname === "/snapshot") return send(res, 200, await run(s, () => statePayload(s, false)));
    if (url.pathname === "/click") return send(res, 200, await run(s, async () => { const via = await doClick(s, body); return { clicked_via: via, ...(await statePayload(s)) }; }));
    if (url.pathname === "/type") return send(res, 200, await run(s, async () => { await doType(s, body); return statePayload(s); }));
    if (url.pathname === "/scroll") return send(res, 200, await run(s, async () => {
      await s.page.mouse.wheel(0, (body.direction === "up" ? -1 : 1) * clampInt(body.amount, 600, 50, 5000));
      await s.page.waitForTimeout(600); return statePayload(s);
    }));
    if (url.pathname === "/wait") return send(res, 200, await run(s, async () => {
      if (body.text) await s.page.waitForFunction((t) => document.body.innerText.includes(t), String(body.text), { timeout: clampInt(body.timeout_ms, 10000, 500, 30000) });
      else await s.page.waitForTimeout(clampInt(body.ms, 1000, 0, 20000));
      return statePayload(s);
    }));
    if (url.pathname === "/close") { await closeSession(s.id); return send(res, 200, { closed: true }); }
    return send(res, 404, { error: "not_found" });
  } catch (e) {
    return send(res, e.status || 500, { error: "error", message: String(e.message || e).slice(0, 500) });
  }
});
server.listen(PORT, HOST, () => console.log(`forge-screen listening on ${HOST}:${PORT}`));
