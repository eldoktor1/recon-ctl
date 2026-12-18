// swap_agent.mjs: the browser half of the A/B swap co-pilot (v4 build items 2 + 3, 2026-12-18).
//
// Runs on WINDOWS beside the debug Brave (WSL cannot reach Windows localhost):
//     node \\wsl.localhost\kali-linux\home\d0k\recon-ctl\tools\swap_agent.mjs
// Node 24, no packages. Talks to the debug Brave over CDP (:9222) and to recon-ui (:8787).
//
// What it does, only while capture is on for a program in recon-ui:
//   1. Captures every request/response the browser makes to that program's in-scope hosts, per
//      browser context (account A = normal window, account B = private window), and ships it to
//      recon-ui with session headers REDACTED. recon-ui re-checks scope + pays on every host.
//   2. Runs replay jobs INSIDE a context: fetch() from a tab of that context, so B's cookies are
//      attached by the browser itself and never leave it. Bearer-style headers B's own app sent
//      are kept in this process's memory (never written, never shipped) and attached likewise.
//      The request goes out through the browser's own proxy (Burp), so it lands in Burp history.
//   3. Login jobs: when a session expired, fills the operator-saved credentials into the login
//      page of that context. Stops and reports on CAPTCHA or 2FA; never tries to get past them.
// GET and HEAD only, enforced again here. Nothing is logged except event names and counts.

import { readFileSync, appendFileSync } from "node:fs";

const UI = process.env.SWAP_UI || "http://localhost:8787";
const CDP = process.env.SWAP_CDP || "http://127.0.0.1:9222";
const TOKEN_FILE = process.env.SWAP_TOKEN_FILE || "\\\\wsl.localhost\\kali-linux\\home\\d0k\\recon\\state\\ui_token";
const VERSION = "1";
const SECRET = /^(cookie|authorization|proxy-authorization)$|token|auth|session|csrf|xsrf|api-?key|secret|signature/i;
const FORBIDDEN = /^(host|content-length|cookie|origin|referer|user-agent|connection|accept-encoding|keep-alive|te|trailer|upgrade|proxy-.*|sec-.*|:.*)$/i;
const TEXTY = /json|xml|text|javascript|html|csv|yaml|graphql|x-www-form/i;

const LOG_FILE = process.argv.includes("--log") ? process.argv[process.argv.indexOf("--log") + 1] : "";
const token = readFileSync(TOKEN_FILE, "utf8").trim();
const log = (...a) => {
  const line = [new Date().toISOString().slice(0, 19), ...a].join(" ");
  if (LOG_FILE) { try { appendFileSync(LOG_FILE, line + "\n"); } catch { /* log dir gone */ } } else console.log(line);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function ui(path, body) {
  const r = await fetch(UI + path, {
    method: body === undefined ? "GET" : "POST",
    headers: { "X-Recon-Token": token, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!r.ok) throw new Error(`${path} -> ${r.status}`);
  return r.json();
}

// ------------------------------------------------------------------------------------ CDP
class Cdp {
  constructor(url) { this.url = url; this.id = 0; this.wait = new Map(); this.handlers = []; }
  async open() {
    this.ws = new WebSocket(this.url);
    await new Promise((ok, bad) => { this.ws.onopen = ok; this.ws.onerror = () => bad(new Error("cdp connect failed")); });
    this.ws.onmessage = (m) => {
      const msg = JSON.parse(m.data);
      if (msg.id && this.wait.has(msg.id)) {
        const { ok, bad } = this.wait.get(msg.id);
        this.wait.delete(msg.id);
        msg.error ? bad(new Error(msg.error.message)) : ok(msg.result);
      } else if (msg.method) {
        for (const h of this.handlers) { try { h(msg); } catch (e) { log("handler error", e.message); } }
      }
    };
    this.closed = new Promise((r) => { this.ws.onclose = r; });
  }
  send(method, params = {}, sessionId) {
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    return new Promise((ok, bad) => {
      this.wait.set(id, { ok, bad });
      setTimeout(() => { if (this.wait.delete(id)) bad(new Error(`${method} timed out`)); }, 30000);
    });
  }
}

// ------------------------------------------------------------------------------------ state
let cdp = null;
let cfg = { capture: false };
let hostRe = null;
let mullvad = null;
const sessions = new Map();   // sessionId -> { targetId, ctx, url, type }
const pending = new Map();    // sessionId:requestId -> flow under construction
const auth = new Map();       // ctx -> Map(host -> {header: value})   (memory only)
let privateCtx = new Set();
const replaying = new Set();  // "ctx|url" of replays in flight: their traffic is not browsing, never captured
let outbox = [];

function patternsToRe(pats) {
  if (!pats || !pats.length) return null;
  const parts = pats.map((p) => {
    p = p.toLowerCase().trim();
    if (p.startsWith("*.")) {
      const rest = p.slice(2).replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[a-z0-9-]*");
      return `(?:[a-z0-9.-]+\\.)?${rest}`;
    }
    return p.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[a-z0-9-]*");
  });
  return new RegExp(`^(?:${parts.join("|")})$`);
}

function hostOf(u) { try { return new URL(u).hostname.toLowerCase(); } catch { return ""; } }
function originOf(u) { try { return new URL(u).origin; } catch { return ""; } }
function inScope(u) { return cfg.capture && hostRe && hostRe.test(hostOf(u)); }

function rememberAuth(ctx, host, headers) {
  for (const [k, v] of Object.entries(headers || {})) {
    if (SECRET.test(k) && !/^(cookie|proxy-authorization)$/i.test(k)) {
      if (!auth.has(ctx)) auth.set(ctx, new Map());
      const m = auth.get(ctx);
      m.set(host, { ...(m.get(host) || {}), [k]: v });
    }
  }
}

function redact(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) out[k] = SECRET.test(k) ? "<redacted>" : String(v).slice(0, 500);
  return out;
}

// ------------------------------------------------------------------------------------ capture
async function attach(targetInfo) {
  if (!["page", "iframe", "worker", "shared_worker", "service_worker"].includes(targetInfo.type)) return;
  for (const s of sessions.values()) if (s.targetId === targetInfo.targetId) return;
  try {
    const { sessionId } = await cdp.send("Target.attachToTarget", { targetId: targetInfo.targetId, flatten: true });
    onAttached(sessionId, targetInfo);
  } catch { /* target went away */ }
}

async function onAttached(sessionId, info, parentCtx) {
  const ctx = info.browserContextId || parentCtx || "";
  sessions.set(sessionId, { targetId: info.targetId, ctx, url: info.url, type: info.type });
  try {
    await cdp.send("Network.enable", { maxPostDataSize: 65536 }, sessionId);
    if (info.type === "page" || info.type === "iframe") {
      await cdp.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true }, sessionId);
    }
  } catch { /* detached meanwhile */ }
}

function onEvent(msg) {
  const { method, params, sessionId } = msg;
  if (method === "Target.targetCreated") return attach(params.targetInfo);
  if (method === "Target.targetInfoChanged") {
    for (const s of sessions.values()) if (s.targetId === params.targetInfo.targetId) s.url = params.targetInfo.url;
    return;
  }
  if (method === "Target.attachedToTarget" && sessionId) {
    const parent = sessions.get(sessionId);
    return onAttached(params.sessionId, params.targetInfo, parent && parent.ctx);
  }
  if (method === "Target.detachedFromTarget") { sessions.delete(params.sessionId); return; }
  const s = sessionId && sessions.get(sessionId);
  if (!s) return;
  const key = `${sessionId}:${params && params.requestId}`;
  if (method === "Network.requestWillBeSent") {
    const r = params.request;
    if (params.redirectResponse) pending.delete(key);
    if (replaying.has(`${s.ctx}|${r.url}`)) return;
    if (!inScope(r.url) || !["XHR", "Fetch", "Document", "Other"].includes(params.type || "Other")) return;
    rememberAuth(s.ctx, hostOf(r.url), r.headers);
    pending.set(key, {
      id: `${sessionId.slice(-6)}-${params.requestId}`.replace(/[^\w.-]/g, ""), ts: params.wallTime || Date.now() / 1000,
      ctx: s.ctx, method: r.method, url: r.url, type: params.type || "",
      origin: originOf(params.documentURL || s.url || ""), req_headers: redact(r.headers),
    });
  } else if (method === "Network.requestWillBeSentExtraInfo") {
    const p = pending.get(key);
    if (p) rememberAuth(p.ctx, hostOf(p.url), params.headers);
  } else if (method === "Network.responseReceived") {
    const p = pending.get(key);
    if (p) { p.status = params.response.status; p.resp_ct = params.response.mimeType || ""; }
  } else if (method === "Network.loadingFinished") {
    const p = pending.get(key);
    if (!p) return;
    pending.delete(key);
    if (!TEXTY.test(p.resp_ct || "") || p.method === "HEAD") { p.resp_body = ""; outbox.push(p); return; }
    cdp.send("Network.getResponseBody", { requestId: params.requestId }, sessionId).then((b) => {
      p.resp_body = (b.base64Encoded ? Buffer.from(b.body, "base64").toString("utf8") : b.body).slice(0, cfg.body_cap || 262144);
      outbox.push(p);
    }, () => { p.resp_body = ""; outbox.push(p); });
  } else if (method === "Network.loadingFailed") {
    pending.delete(key);
  }
}

async function flush() {
  if (!outbox.length || !cfg.capture) { outbox = cfg.capture ? outbox : []; return; }
  const batch = outbox.splice(0, 200);
  try {
    const r = await ui("/api/swap/agent/flows", { key: cfg.key, flows: batch });
    if (r.kept || r.dropped) log(`flows kept=${r.kept} dropped=${r.dropped}`);
  } catch (e) { log("ship failed:", e.message); outbox.unshift(...batch.slice(0, 1000)); }
}

// ------------------------------------------------------------------------------------ jobs
async function pageIn(ctx, origin) {
  for (const [sid, s] of sessions) if (s.type === "page" && s.ctx === ctx && originOf(s.url) === origin) return sid;
  if (!origin) for (const [sid, s] of sessions) if (s.type === "page" && s.ctx === ctx) return sid;
  const { targetId } = await cdp.send("Target.createTarget", { url: origin ? origin + "/" : "about:blank", browserContextId: ctx || undefined, background: true });
  for (let i = 0; i < 40; i++) {
    await sleep(250);
    for (const [sid, s] of sessions) if (s.targetId === targetId) { await sleep(2500); return sid; }
  }
  throw new Error("could not open a tab in that browser context");
}

async function evalIn(sid, fnSrc, arg) {
  const r = await cdp.send("Runtime.evaluate", {
    expression: `(${fnSrc})(${JSON.stringify(arg)})`, awaitPromise: true, returnByValue: true, userGesture: true,
  }, sid);
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.text || "page script failed");
  return r.result.value;
}

const FETCH_IN_PAGE = `async (p) => {
  try {
    const r = await fetch(p.url, { method: p.method, headers: p.headers, credentials: "include", redirect: "manual", cache: "no-store" });
    const body = p.method === "HEAD" ? "" : await r.text();
    return { status: r.status, ct: r.headers.get("content-type") || "", redirected: r.type === "opaqueredirect", body: body.slice(0, p.cap) };
  } catch (e) { return { error: String(e) }; }
}`;

async function runReplay(job) {
  if (!["GET", "HEAD"].includes(job.method)) return { id: job.id, error: "refused: GET and HEAD only" };
  const host = hostOf(job.url);
  const headers = {};
  for (const [k, v] of Object.entries(job.headers || {})) if (v !== "<redacted>" && !FORBIDDEN.test(k)) headers[k] = v;
  const own = (auth.get(job.ctx) || new Map()).get(host) || {};
  for (const [k, v] of Object.entries(own)) if (!FORBIDDEN.test(k)) headers[k] = v;
  const wantedAuth = Object.entries(job.headers || {}).filter(([k, v]) => v === "<redacted>" && !/^cookie$/i.test(k) && !FORBIDDEN.test(k)).map(([k]) => k);
  const missing = wantedAuth.filter((k) => !Object.keys(own).some((o) => o.toLowerCase() === k.toLowerCase()));
  const sid = await pageIn(job.ctx, job.origin || originOf(job.url));
  const tag = `${job.ctx}|${job.url}`;
  replaying.add(tag);
  let res;
  try {
    res = await evalIn(sid, FETCH_IN_PAGE, { url: job.url, method: job.method, headers, cap: cfg.body_cap || 262144 });
  } finally {
    setTimeout(() => replaying.delete(tag), 2000);
  }
  if (missing.length && !res.error) res.note = `B never sent ${missing.join(", ")} for ${host}: browse as B on this app first`;
  return { id: job.id, ...res };
}

const LOGIN_STEP = `(p) => {
  const vis = (e) => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e); return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && s.display !== "none"; };
  const all = (sel) => [...document.querySelectorAll(sel)].filter(vis);
  if (all('iframe[src*="recaptcha"],iframe[src*="hcaptcha"],iframe[src*="challenges.cloudflare"],iframe[src*="arkose"],iframe[src*="funcaptcha"],.g-recaptcha,.h-captcha,.cf-turnstile').length) return { state: "captcha" };
  if (all('input[autocomplete="one-time-code"],input[name*="otp" i],input[name*="totp" i],input[id*="otp" i],input[name*="2fa" i],input[name*="mfa" i]').length) return { state: "otp" };
  const pw = all('input[type="password"]')[0];
  const user = all('input[type="email"],input[autocomplete="username"],input[autocomplete="email"],input[name*="user" i],input[name*="email" i],input[name*="login" i],input[id*="email" i],input[id*="user" i]').filter((e) => e.type !== "password" && e.type !== "hidden")[0];
  if (!pw && !user) return { state: "no-form", url: location.href };
  const set = (el, v) => { const d = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value"); el.focus(); d.set.call(el, v); el.dispatchEvent(new Event("input", { bubbles: true })); el.dispatchEvent(new Event("change", { bubbles: true })); };
  if (user && !user.value && p.user) set(user, p.user);
  if (pw) set(pw, p.pass);
  const form = (pw || user).form;
  const label = (b) => (b.innerText || b.value || b.getAttribute("aria-label") || "").trim();
  const btns = (form ? [...form.querySelectorAll("button,input[type=submit]")] : []).concat(all("button,input[type=submit],[role=button]")).filter(vis);
  const btn = btns.find((b) => /log ?in|sign ?in|next|continue|submit|weiter|anmelden|connexion|se connecter|entrar|accedi|inloggen/i.test(label(b))) || (form && btns.find((b) => b.type === "submit"));
  if (btn) btn.click(); else if (form) (form.requestSubmit ? form.requestSubmit() : form.submit());
  return { state: pw ? "sent-password" : "sent-user" };
}`;

async function runLogin(job) {
  const c = job.cred || {};
  const user = c.email || c.username;
  if (!user || !c.password || !job.url) return { id: job.id, status: "failed", detail: "no saved credentials" };
  let ctx = job.ctx;
  if (!ctx) ({ browserContextId: ctx } = await cdp.send("Target.createBrowserContext", { disposeOnDetach: false }));
  const { targetId } = await cdp.send("Target.createTarget", { url: job.url, browserContextId: ctx, background: true });
  let sid = null;
  for (let i = 0; i < 40 && !sid; i++) { await sleep(250); for (const [k, s] of sessions) if (s.targetId === targetId) sid = k; }
  if (!sid) return { id: job.id, status: "failed", detail: "login tab did not open" };
  const loginHost = hostOf(job.url);
  let sentPassword = false;
  try {
    for (let step = 0; step < 8; step++) {
      await sleep(3000);
      const r = await evalIn(sid, LOGIN_STEP, { user, pass: sentPassword ? c.password : c.password });
      if (r.state === "captcha") return { id: job.id, ctx, status: "needs-you", detail: "CAPTCHA on the login page: solve it in that tab" };
      if (r.state === "otp") return { id: job.id, ctx, status: "needs-you", detail: "2FA code requested: enter it in that tab" };
      if (r.state === "no-form") {
        if (sentPassword || hostOf(r.url) !== loginHost) {
          await cdp.send("Target.closeTarget", { targetId }).catch(() => {});
          return { id: job.id, ctx, status: "logged-in", detail: `landed on ${hostOf(r.url)}` };
        }
        continue;
      }
      if (r.state === "sent-password") sentPassword = true;
    }
    return { id: job.id, ctx, status: "failed", detail: "login form still showing after 8 steps (wrong password, or a step it does not recognise)" };
  } finally {
    c.password = "";
  }
}

async function handle(job) {
  log(`job ${job.type} ${job.id}`);
  try {
    const res = job.type === "login" ? await runLogin(job) : await runReplay(job);
    await ui("/api/swap/agent/result", res);
    log(`job ${job.id} -> ${res.status ?? res.error ?? ""}`);
  } catch (e) {
    await ui("/api/swap/agent/result", { id: job.id, error: String(e.message || e), status: job.type === "login" ? "failed" : undefined, detail: String(e.message || e) }).catch(() => {});
  }
}

// ------------------------------------------------------------------------------------ loops
async function contexts() {
  try { privateCtx = new Set((await cdp.send("Target.getBrowserContexts")).browserContextIds || []); } catch { /* old browser */ }
  const by = new Map();
  for (const s of sessions.values()) {
    if (s.type !== "page") continue;
    if (!by.has(s.ctx)) by.set(s.ctx, { id: s.ctx, private: privateCtx.has(s.ctx), tabs: [] });
    by.get(s.ctx).tabs.push(hostOf(s.url) || s.url.slice(0, 40));
  }
  return [...by.values()];
}

async function checkMullvad() {
  try {
    const r = await fetch("https://am.i.mullvad.net/json", { signal: AbortSignal.timeout(10000) });
    mullvad = Boolean((await r.json()).mullvad_exit_ip);
  } catch { mullvad = null; }
}

async function connect() {
  const v = await (await fetch(CDP + "/json/version")).json();
  cdp = new Cdp(v.webSocketDebuggerUrl);
  await cdp.open();
  cdp.handlers.push(onEvent);
  await cdp.send("Target.setDiscoverTargets", { discover: true });
  for (const t of (await cdp.send("Target.getTargets")).targetInfos) await attach(t);
  log(`connected to ${v.Browser}, ${sessions.size} target(s)`);
}

async function main() {
  log(`swap agent v${VERSION}: ui ${UI}, cdp ${CDP}`);
  checkMullvad();
  setInterval(checkMullvad, 300000);
  setInterval(flush, 1500);
  for (;;) {
    if (!cdp) {
      try { await connect(); } catch (e) { log("waiting for the debug Brave:", e.message); cdp = null; }
      if (cdp) cdp.closed.then(() => { log("browser connection lost"); cdp = null; sessions.clear(); pending.clear(); auth.clear(); });
    }
    try {
      const next = await ui("/api/swap/agent/config");
      if (next.capture !== cfg.capture || next.key !== cfg.key) log(next.capture ? `capturing for ${next.key}` : "capture off");
      cfg = next;
      hostRe = patternsToRe(cfg.patterns);
      const ctxs = cdp ? await contexts() : [];
      const sess = {};
      for (const [ctx, m] of auth) sess[ctx] = [...m.keys()];
      const { jobs } = await ui("/api/swap/agent/poll", { cdp: Boolean(cdp), mullvad, version: VERSION, contexts: ctxs, sessions: sess });
      for (const j of jobs) {
        if (!cdp) { await ui("/api/swap/agent/result", { id: j.id, error: "browser not connected", status: "failed" }).catch(() => {}); continue; }
        handle(j);
      }
    } catch (e) { log("recon-ui unreachable:", e.message); }
    await sleep(cdp ? 1500 : 5000);
  }
}

main();
