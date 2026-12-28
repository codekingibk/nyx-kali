// NYX Kali gateway — one door into the box.
//   GUI:  login-gated reverse proxy to websockify/noVNC (HTTP + WebSocket)
//   API:  token-gated /api/exec, /api/status, /api/screenshot
//   Open: /api/health (Render health check), /login, /api/login
import http from "node:http";
import net from "node:net";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const VERSION = "1.1.0";
const SERVICE = "nyx-kali";
const PORT = Number(process.env.PORT) || 8080;
const KALI_USER = process.env.KALI_USER || "nyx";
const KALI_PASSWORD = process.env.KALI_PASSWORD || "";
const KALI_TOKEN = process.env.KALI_TOKEN || "";
const KALI_HOME = process.env.KALI_HOME || `/home/${KALI_USER}`;
const KALI_DISPLAY = process.env.KALI_DISPLAY || ":1";
const KALI_GEOMETRY = process.env.KALI_GEOMETRY || "1280x800";
const WEBSOCKIFY_PORT = Number(process.env.WEBSOCKIFY_PORT) || 6080;
const LOGIN_HTML = path.join(HERE, "login.html");
const COOKIE_NAME = "nyx_kali_session";
const COOKIE_TTL_S = 7 * 24 * 3600;
const SESSION_KEY = crypto
  .createHash("sha256")
  .update(`nyx-kali-session:${KALI_USER}:${KALI_PASSWORD}:${KALI_TOKEN}`)
  .digest();
const MAX_BODY = 256 * 1024;
const MAX_OUTPUT = 200 * 1024;

const TOOL_BINS = [
  "nmap", "masscan", "msfconsole", "searchsploit", "sqlmap", "hydra", "john", "hashcat",
  "aircrack-ng", "bettercap", "gobuster", "ffuf", "feroxbuster", "dirb", "dirsearch", "nikto",
  "wpscan", "nuclei", "dalfox", "commix", "whatweb", "wafw00f", "dnsrecon", "dnsenum", "fierce",
  "amass", "subfinder", "theharvester", "recon-ng", "responder", "netexec", "nxc", "crackmapexec",
  "evil-winrm", "impacket-psexec", "kerbrute", "setoolkit", "mitmproxy", "radare2", "r2", "gdb",
  "binwalk", "steghide", "exiftool", "fls", "icat", "volatility3", "tshark", "tcpdump",
  "arp-scan", "enum4linux", "enum4linux-ng", "smbclient", "ldapsearch", "onesixtyone", "snmpwalk",
  "macchanger", "sslscan", "sslyze", "testssl.sh", "proxychains4", "medusa", "crunch", "cewl",
  "wpscan", "wfuzz", "hcxdumptool", "hcxtools", "reaver", "bully", "pixiewps", "mdk4",
  "pwntools", "ropgadget", "apktool", "patchelf", "firefox-esr", "xterm", "scrot", "xdotool", "wmctrl",
];

/* --------------------------------- helpers -------------------------------- */

function safeEqual(a, b) {
  const ba = Buffer.from(String(a ?? ""), "utf8");
  const bb = Buffer.from(String(b ?? ""), "utf8");
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...extraHeaders,
  });
  res.end(body);
}

function readBody(req, limit = MAX_BODY) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > limit) {
        reject(Object.assign(new Error("body too large"), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of String(header).split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function makeSessionCookie(req) {
  const exp = Math.floor(Date.now() / 1000) + COOKIE_TTL_S;
  const payload = `${KALI_USER}.${exp}`;
  const sig = crypto.createHmac("sha256", SESSION_KEY).update(payload).digest("base64url");
  const value = Buffer.from(payload, "utf8").toString("base64url") + "." + sig;
  const secure = String(req.headers["x-forwarded-proto"] || "").includes("https") ? "; Secure" : "";
  return `${COOKIE_NAME}=${value}; Path=/; Max-Age=${COOKIE_TTL_S}; HttpOnly; SameSite=Lax${secure}`;
}

function validSessionCookie(req) {
  const token = parseCookies(req.headers.cookie)[COOKIE_NAME];
  if (!token) return false;
  const dot = token.lastIndexOf(".");
  if (dot < 0) return false;
  const payload = Buffer.from(token.slice(0, dot), "base64url").toString("utf8");
  const sig = token.slice(dot + 1);
  const expect = crypto.createHmac("sha256", SESSION_KEY).update(payload).digest("base64url");
  if (!safeEqual(sig, expect)) return false;
  const [user, exp] = payload.split(".");
  if (user !== KALI_USER) return false;
  return Number(exp) > Math.floor(Date.now() / 1000);
}

function validBasic(req) {
  const h = req.headers.authorization;
  if (!h || !h.startsWith("Basic ")) return false;
  let decoded = "";
  try {
    decoded = Buffer.from(h.slice(6).trim(), "base64").toString("utf8");
  } catch {
    return false;
  }
  const i = decoded.indexOf(":");
  if (i < 0) return false;
  const user = decoded.slice(0, i);
  const pass = decoded.slice(i + 1);
  // Evaluate both comparisons so timing does not reveal which one failed.
  const okUser = safeEqual(user, KALI_USER);
  const okPass = safeEqual(pass, KALI_PASSWORD);
  return okUser && okPass;
}

const isGuiAuthed = (req) => validSessionCookie(req) || validBasic(req);

function clientToken(req) {
  const h = req.headers["x-kali-token"];
  if (typeof h === "string" && h) return h;
  const a = req.headers.authorization || "";
  if (a.startsWith("Bearer ")) return a.slice(7).trim();
  return "";
}

const isApiAuthed = (req) => Boolean(KALI_TOKEN) && safeEqual(clientToken(req), KALI_TOKEN);

function whichSync(name) {
  const dirs = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];
  for (const d of dirs) {
    const p = path.join(d, name);
    try {
      fs.accessSync(p, fs.constants.X_OK);
      return p;
    } catch {}
  }
  return null;
}

function runQuick(cmd, args, timeoutMs = 4000) {
  return new Promise((resolve) => {
    let out = "";
    const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "ignore"] });
    const timer = setTimeout(() => {
      try { child.kill("SIGKILL"); } catch {}
      resolve(out);
    }, timeoutMs);
    child.stdout.on("data", (c) => { out += c.toString("utf8"); });
    child.on("error", () => { clearTimeout(timer); resolve(out); });
    child.on("close", () => { clearTimeout(timer); resolve(out); });
  });
}

/* ---------------------------------- status -------------------------------- */

function readMeminfo() {
  try {
    const raw = fs.readFileSync("/proc/meminfo", "utf8");
    const get = (k) => {
      const m = raw.match(new RegExp(`^${k}:\\s+(\\d+) kB`, "m"));
      return m ? Number(m[1]) : 0;
    };
    const total = get("MemTotal");
    const avail = get("MemAvailable") || get("MemFree");
    return { total_mb: Math.round(total / 1024), available_mb: Math.round(avail / 1024), used_mb: Math.round((total - avail) / 1024) };
  } catch {
    return { total_mb: 0, available_mb: 0, used_mb: 0 };
  }
}

function readUptime() {
  try {
    return Math.round(Number(fs.readFileSync("/proc/uptime", "utf8").split(" ")[0]));
  } catch {
    return 0;
  }
}

/** Seconds since this container's PID 1 started (the box's own uptime). */
async function readContainerUptime() {
  const s = (await runQuick("ps", ["-o", "etimes=", "-p", "1"], 2000)).trim();
  const n = Number(s);
  return Number.isFinite(n) && n >= 0 ? Math.round(n) : 0;
}

function readCgroup() {
  const out = { memory_limit_mb: 0, memory_used_mb: 0, cpu_quota_cores: 0 };
  const readInt = (p) => {
    try {
      const n = Number(fs.readFileSync(p, "utf8").trim());
      return Number.isFinite(n) ? n : 0;
    } catch {
      return 0;
    }
  };
  // cgroup v2 first, v1 fallback. A limit >= 1<<60 means "unlimited".
  let lim = readInt("/sys/fs/cgroup/memory.max");
  let cur = readInt("/sys/fs/cgroup/memory.current");
  if (!lim) lim = readInt("/sys/fs/cgroup/memory/memory.limit_in_bytes");
  if (!cur) cur = readInt("/sys/fs/cgroup/memory/memory.usage_in_bytes");
  // 2 ** 60, not 1 << 60: JS shifts are 32-bit, so 1 << 60 would be 1 << 28 (256 MiB).
  const UNLIMITED = 2 ** 60;
  if (lim > 0 && lim < UNLIMITED) out.memory_limit_mb = Math.round(lim / 1048576);
  if (cur > 0) out.memory_used_mb = Math.round(cur / 1048576);
  try {
    const raw = fs.readFileSync("/sys/fs/cgroup/cpu.max", "utf8").trim().split(/\s+/);
    const q = Number(raw[0]);
    const p = Number(raw[1]);
    if (Number.isFinite(q) && Number.isFinite(p) && q > 0 && p > 0) out.cpu_quota_cores = Math.round((q / p) * 100) / 100;
  } catch {
    const q = readInt("/sys/fs/cgroup/cpu/cpu.cfs_quota_us");
    const p = readInt("/sys/fs/cgroup/cpu/cpu.cfs_period_us");
    if (q > 0 && p > 0) out.cpu_quota_cores = Math.round((q / p) * 100) / 100;
  }
  return out;
}

function readNoNewPrivs() {
  try {
    const m = fs.readFileSync("/proc/self/status", "utf8").match(/^NoNewPrivs:\s+(\d+)/m);
    return m ? m[1] === "1" : null;
  } catch {
    return null;
  }
}

async function readFileCaps() {
  const out = (await runQuick("/bin/sh", ["-c", "getcap -r /usr/bin /usr/sbin /usr/lib /usr/libexec /opt 2>/dev/null | head -20"], 8000)).trim();
  const files = out
    ? out
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean)
        .map((l) => l.split(/\s+/)[0])
    : [];
  return { count: files.length, files };
}

function readLoad() {
  try {
    return fs.readFileSync("/proc/loadavg", "utf8").trim().split(/\s+/).slice(0, 3).map(Number);
  } catch {
    return [];
  }
}

async function buildStatus() {
  const [procs, containerUptimeS, fileCaps] = await Promise.all([
    runQuick("ps", ["-eo", "pid,comm,%cpu,%mem", "--sort=-%mem"], 3000),
    readContainerUptime(),
    readFileCaps(),
  ]);
  const processList = procs
    .split("\n")
    .slice(1, 16)
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => {
      const m = l.match(/^(\d+)\s+(\S+)\s+([\d.]+)\s+([\d.]+)$/);
      return m ? { pid: Number(m[1]), name: m[2], cpu: Number(m[3]), mem: Number(m[4]) } : null;
    })
    .filter(Boolean);
  const installed = TOOL_BINS.filter((b) => whichSync(b));
  const hostMem = readMeminfo();
  const cg = readCgroup();
  const memory = cg.memory_limit_mb
    ? {
        source: "cgroup",
        total_mb: cg.memory_limit_mb,
        used_mb: cg.memory_used_mb,
        available_mb: Math.max(0, cg.memory_limit_mb - cg.memory_used_mb),
        host_total_mb: hostMem.total_mb,
      }
    : { source: "host", total_mb: hostMem.total_mb, used_mb: hostMem.used_mb, available_mb: hostMem.available_mb };
  return {
    ok: true,
    service: SERVICE,
    version: VERSION,
    hostname: os.hostname(),
    uptime_s: containerUptimeS,
    host_uptime_s: readUptime(),
    load: readLoad(),
    memory,
    cpu: { host_cores: os.cpus().length, quota_cores: cg.cpu_quota_cores || null },
    file_caps: fileCaps,
    sandbox: { no_new_privs: readNoNewPrivs(), uid: typeof process.getuid === "function" ? process.getuid() : null, sudo: false, raw_sockets: false },
    desktop: {
      display: KALI_DISPLAY,
      geometry: KALI_GEOMETRY,
      x11_socket: fs.existsSync(`/tmp/.X11-unix/X${KALI_DISPLAY.replace(":", "")}`),
      xvnc_running: Boolean(whichSync("pgrep")) ? (await runQuick("pgrep", ["-x", "Xvnc"], 2000)).trim().length > 0 : null,
      session_user: KALI_USER,
      gui_url: "https://nyx-kali.onrender.com/vnc.html?autoconnect=true&resize=scale&reconnect=true",
    },
    tools_installed: installed,
    tools_installed_count: installed.length,
    processes: processList,
    timestamp: new Date().toISOString(),
  };
}

/* ----------------------------------- exec --------------------------------- */

function clampInt(v, def, min, max) {
  const n = Number(v);
  if (!Number.isFinite(n)) return def;
  return Math.min(max, Math.max(min, Math.round(n)));
}

function runExec({ command, cwd, timeoutMs, stdin }) {
  return new Promise((resolve) => {
    const started = Date.now();
    const workdir = cwd && fs.existsSync(cwd) && fs.statSync(cwd).isDirectory() ? cwd : KALI_HOME;
    const env = {
      ...process.env,
      HOME: KALI_HOME,
      USER: KALI_USER,
      LOGNAME: KALI_USER,
      DISPLAY: KALI_DISPLAY,
      TERM: "xterm-256color",
      LANG: "C.UTF-8",
      LC_ALL: "C.UTF-8",
    };
    let child;
    try {
      child = spawn("/bin/bash", ["-lc", command], {
        cwd: workdir,
        env,
        detached: true,
        stdio: ["pipe", "pipe", "pipe"],
      });
    } catch (e) {
      resolve({ ok: false, error: `spawn failed: ${e.message}`, exit_code: null, stdout: "", stderr: "", timed_out: false, duration_ms: Date.now() - started });
      return;
    }
    let stdout = "";
    let stderr = "";
    let outTrunc = false;
    let errTrunc = false;
    let timedOut = false;
    let settled = false;

    const finish = (extra = {}) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(killTimer);
      resolve({
        ok: extra.exit_code === 0,
        exit_code: extra.exit_code ?? null,
        signal: extra.signal ?? null,
        stdout,
        stderr,
        stdout_truncated: outTrunc,
        stderr_truncated: errTrunc,
        timed_out: timedOut,
        duration_ms: Date.now() - started,
        cwd: workdir,
        ...(extra.error ? { error: extra.error } : {}),
      });
    };

    let killTimer = null;
    const timer = setTimeout(() => {
      timedOut = true;
      try { process.kill(-child.pid, "SIGTERM"); } catch {}
      killTimer = setTimeout(() => {
        try { process.kill(-child.pid, "SIGKILL"); } catch {}
      }, 1200);
      // If a detached grandchild keeps the pipes open, stop waiting shortly after SIGKILL.
      setTimeout(() => finish({ exit_code: null, signal: "SIGKILL", error: `timed out after ${timeoutMs}ms` }), 3000);
    }, timeoutMs);

    child.stdout.on("data", (c) => {
      const s = c.toString("utf8");
      if (stdout.length + s.length > MAX_OUTPUT) {
        stdout += s.slice(0, Math.max(0, MAX_OUTPUT - stdout.length));
        outTrunc = true;
      } else stdout += s;
    });
    child.stderr.on("data", (c) => {
      const s = c.toString("utf8");
      if (stderr.length + s.length > MAX_OUTPUT) {
        stderr += s.slice(0, Math.max(0, MAX_OUTPUT - stderr.length));
        errTrunc = true;
      } else stderr += s;
    });
    child.on("error", (e) => finish({ exit_code: null, error: e.message }));
    child.on("close", (code, signal) => {
      finish({ exit_code: code, signal: signal || null, ...(timedOut ? { error: `timed out after ${timeoutMs}ms` } : {}) });
    });

    if (typeof stdin === "string" && stdin.length) child.stdin.write(stdin);
    child.stdin.end();
  });
}

/* -------------------------------- screenshot ------------------------------ */

function takeScreenshot() {
  return new Promise(async (resolve) => {
    const scrot = whichSync("scrot");
    if (!scrot) return resolve({ ok: false, error: "scrot is not installed on this box" });
    const file = `/tmp/nyx-shot-${crypto.randomBytes(6).toString("hex")}.png`;
    const res = await runExec({ command: `scrot -o -q 80 ${JSON.stringify(file)}`, cwd: KALI_HOME, timeoutMs: 8000 });
    try {
      if (!fs.existsSync(file)) return resolve({ ok: false, error: `screenshot failed: ${(res.stderr || res.stdout || "no file").slice(0, 300)}` });
      const buf = fs.readFileSync(file);
      const b64 = buf.toString("base64");
      resolve({ ok: true, mime: "image/png", bytes: buf.length, width: KALI_GEOMETRY.split("x")[0], height: KALI_GEOMETRY.split("x")[1], png_base64: b64 });
    } catch (e) {
      resolve({ ok: false, error: e.message });
    } finally {
      try { fs.unlinkSync(file); } catch {}
    }
  });
}

/* ---------------------------------- proxy --------------------------------- */

function proxyHttp(req, res) {
  const headers = { ...req.headers, host: `127.0.0.1:${WEBSOCKIFY_PORT}` };
  delete headers["x-kali-token"];
  const upstream = http.request(
    { host: "127.0.0.1", port: WEBSOCKIFY_PORT, method: req.method, path: req.url, headers },
    (up) => {
      res.writeHead(up.statusCode || 502, up.headers);
      up.pipe(res);
    }
  );
  upstream.on("error", () => {
    if (!res.headersSent) sendJson(res, 502, { ok: false, error: "noVNC upstream unavailable — the desktop is still starting" });
    else res.destroy();
  });
  req.pipe(upstream);
}

function proxyUpgrade(req, socket, head) {
  if (!isGuiAuthed(req)) {
    socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    socket.destroy();
    return;
  }
  const upstream = net.connect(WEBSOCKIFY_PORT, "127.0.0.1", () => {
    let raw = `${req.method} ${req.url} HTTP/${req.httpVersion}\r\n`;
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      raw += `${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}\r\n`;
    }
    raw += "\r\n";
    upstream.write(raw);
    if (head && head.length) upstream.write(head);
    socket.pipe(upstream).pipe(socket);
  });
  upstream.on("error", () => socket.destroy());
  socket.on("error", () => upstream.destroy());
  upstream.setNoDelay?.(true);
  socket.setNoDelay?.(true);
}

/* ---------------------------------- server -------------------------------- */

const server = http.createServer(async (req, res) => {
  let url;
  try {
    url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  } catch {
    return sendJson(res, 400, { ok: false, error: "bad request" });
  }
  const p = url.pathname.replace(/\/+$/, "") || "/";

  // --- open routes ---
  if (p === "/api/health") {
    if (req.method !== "GET" && req.method !== "HEAD") return sendJson(res, 405, { ok: false, error: "method not allowed" });
    const x11 = fs.existsSync(`/tmp/.X11-unix/X${KALI_DISPLAY.replace(":", "")}`);
    return sendJson(res, 200, {
      ok: x11,
      service: SERVICE,
      version: VERSION,
      status: x11 ? "up" : "starting",
      x11_socket: x11,
      uptime_s: await readContainerUptime(),
      host_uptime_s: readUptime(),
      timestamp: new Date().toISOString(),
    });
  }
  if (p === "/login" && req.method === "GET") {
    if (isGuiAuthed(req)) {
      res.writeHead(302, { Location: "/vnc.html?autoconnect=true&resize=scale&reconnect=true" });
      return res.end();
    }
    try {
      const html = fs.readFileSync(LOGIN_HTML, "utf8");
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy":
          "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'",
      });
      return res.end(html);
    } catch {
      return sendJson(res, 500, { ok: false, error: "login page missing" });
    }
  }
  if (p === "/api/login" && req.method === "POST") {
    let body;
    try {
      body = JSON.parse((await readBody(req, 8192)) || "{}");
    } catch {
      return sendJson(res, 400, { ok: false, error: "invalid JSON" });
    }
    const user = typeof body.username === "string" ? body.username : "";
    const pass = typeof body.password === "string" ? body.password : "";
    const ok = safeEqual(user, KALI_USER) && safeEqual(pass, KALI_PASSWORD);
    if (!ok) return sendJson(res, 401, { ok: false, error: "wrong username or password" });
    return sendJson(res, 200, { ok: true }, { "Set-Cookie": makeSessionCookie(req) });
  }
  if (p === "/api/login" && req.method === "GET") return sendJson(res, 405, { ok: false, error: "method not allowed" });
  if (p === "/favicon.ico") {
    res.writeHead(204);
    return res.end();
  }

  // --- token API ---
  if (p === "/api/exec") {
    if (req.method !== "POST") return sendJson(res, 405, { ok: false, error: "method not allowed" });
    if (!isApiAuthed(req)) return sendJson(res, 401, { ok: false, error: "missing or invalid X-Kali-Token" });
    let body;
    try {
      body = JSON.parse((await readBody(req)) || "{}");
    } catch (e) {
      return sendJson(res, e.status || 400, { ok: false, error: e.status === 413 ? "request body too large" : "invalid JSON body" });
    }
    const command = typeof body.command === "string" ? body.command : typeof body.cmd === "string" ? body.cmd : "";
    if (!command.trim()) return sendJson(res, 400, { ok: false, error: "command is required" });
    if (command.length > 12000) return sendJson(res, 400, { ok: false, error: "command too long (max 12000 chars)" });
    const timeoutMs = clampInt(body.timeout_ms, 30000, 1000, 120000);
    const cwd = typeof body.cwd === "string" && body.cwd.startsWith("/") ? body.cwd : undefined;
    const result = await runExec({ command, cwd, timeoutMs, stdin: typeof body.stdin === "string" ? body.stdin : undefined });
    return sendJson(res, 200, result);
  }
  if (p === "/api/status") {
    if (req.method !== "GET" && req.method !== "POST") return sendJson(res, 405, { ok: false, error: "method not allowed" });
    if (!isApiAuthed(req)) return sendJson(res, 401, { ok: false, error: "missing or invalid X-Kali-Token" });
    return sendJson(res, 200, await buildStatus());
  }
  if (p === "/api/screenshot") {
    if (req.method !== "POST" && req.method !== "GET") return sendJson(res, 405, { ok: false, error: "method not allowed" });
    if (!isApiAuthed(req)) return sendJson(res, 401, { ok: false, error: "missing or invalid X-Kali-Token" });
    return sendJson(res, 200, await takeScreenshot());
  }
  if (p.startsWith("/api/")) return sendJson(res, 404, { ok: false, error: `not found: ${req.method} ${p}` });

  // --- GUI: authenticated reverse proxy to noVNC/websockify ---
  if (req.method === "GET" || req.method === "HEAD") {
    if (!isGuiAuthed(req)) {
      if (req.headers.accept && String(req.headers.accept).includes("application/json")) {
        return sendJson(res, 401, { ok: false, error: "login required" });
      }
      res.writeHead(302, { Location: "/login", "Cache-Control": "no-store" });
      return res.end();
    }
    if (p === "/") {
      // Basic-auth callers get the cookie too, so the WebSocket upgrade carries a session.
      const headers = validBasic(req) ? { "Set-Cookie": makeSessionCookie(req) } : {};
      res.writeHead(302, { ...headers, Location: "/vnc.html?autoconnect=true&resize=scale&reconnect=true" });
      return res.end();
    }
    return proxyHttp(req, res);
  }
  return sendJson(res, 405, { ok: false, error: "method not allowed" });
});

server.on("upgrade", (req, socket, head) => {
  let p = "/";
  try {
    p = new URL(req.url || "/", "http://localhost").pathname;
  } catch {}
  if (!p.startsWith("/api/")) return proxyUpgrade(req, socket, head);
  socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
  socket.destroy();
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`[nyx-kali gateway] v${VERSION} listening on :${PORT} — gui→127.0.0.1:${WEBSOCKIFY_PORT}, user=${KALI_USER}`);
});

function shutdown(sig) {
  console.log(`[nyx-kali gateway] ${sig} received, closing`);
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 3000).unref();
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
process.on("unhandledRejection", (e) => console.error("[nyx-kali gateway] unhandledRejection:", e));
process.on("uncaughtException", (e) => console.error("[nyx-kali gateway] uncaughtException:", e));
