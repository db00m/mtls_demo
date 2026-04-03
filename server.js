const fs = require("node:fs");
const http = require("node:http");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");
const { URL } = require("node:url");

const HTTP_PORT = Number(process.env.PORT || 3000);
const HTTPS_PORT = Number(process.env.HTTPS_PORT || 3443);
const HOST = process.env.HOST || "127.0.0.1";
const SESSION_COOKIE = "mtls_demo_session";
const AUTOLOGIN_SUPPRESS_COOKIE = "mtls_demo_autologin_suppress";
const CERT_DIR = path.join(__dirname, "certs");
const TLS_KEY_FILE = path.join(CERT_DIR, "localhost-key.pem");
const TLS_CERT_FILE = path.join(CERT_DIR, "localhost-cert.pem");
const TLS_CA_FILE = path.join(CERT_DIR, "ca-cert.pem");
const LOCAL_CA_KEY_FILE = path.join(CERT_DIR, "ca-key.pem");
const REQUEST_CLIENT_CERT = process.env.REQUEST_CLIENT_CERT === "true";
const REQUIRE_CLIENT_CERT = process.env.REQUIRE_CLIENT_CERT === "true";
const ENROLLMENT_TTL_MS = 10 * 60 * 1000;
const CLIENT_CERT_TTL_DAYS = Number(process.env.CLIENT_CERT_TTL_DAYS || 30);

const users = new Map([
  ["alice@example.com", {
    username: "alice@example.com",
    password: "password123",
    displayName: "Alice Example",
    boundCertFingerprint256: null,
    certSubjects: ["alice@example.com", "Alice Example"],
  }],
  ["bob@example.com", {
    username: "bob@example.com",
    password: "hunter2",
    displayName: "Bob Example",
    boundCertFingerprint256: null,
    certSubjects: ["bob@example.com", "Bob Example"],
  }],
  ["demo", {
    username: "demo",
    password: "demo",
    displayName: "Demo User",
    boundCertFingerprint256: null,
    certSubjects: ["demo", "Demo User"],
  }],
].map(([username, user]) => [
  username,
  {
    ...user,
    certSubjects: user.certSubjects.map((value) => normalizeUserKey(value)),
  },
]));

const sessions = new Map();
const enrollmentRequests = new Map();

function createId() {
  return crypto.randomBytes(24).toString("base64url");
}

function normalizeUserKey(value) {
  return String(value || "").trim().toLowerCase();
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function parseCookies(header = "") {
  const cookies = {};
  for (const part of header.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) {
      continue;
    }
    const separator = trimmed.indexOf("=");
    const key = separator === -1 ? trimmed : trimmed.slice(0, separator);
    const value = separator === -1 ? "" : trimmed.slice(separator + 1);
    cookies[key] = decodeURIComponent(value);
  }
  return cookies;
}

function getRequestBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
      if (body.length > 1024 * 1024) {
        req.destroy();
        reject(new Error("Request body too large"));
      }
    });
    req.on("end", () => resolve(body));
    req.on("error", reject);
  });
}

function parseForm(body) {
  const result = {};
  for (const [key, value] of new URLSearchParams(body).entries()) {
    result[key] = value;
  }
  return result;
}

function getBearerToken(req) {
  const authorization = String(req.headers.authorization || "");
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : "";
}

function getBaseUrl(req) {
  const protocol = req.socket.encrypted ? "https" : "http";
  const hostHeader = req.headers.host || `${HOST}:${protocol === "https" ? HTTPS_PORT : HTTP_PORT}`;
  return `${protocol}://${hostHeader}`;
}

function getUserByUsername(username) {
  return users.get(normalizeUserKey(username)) || null;
}

function findUserByBoundFingerprint(fingerprint256) {
  if (!fingerprint256) {
    return null;
  }

  for (const user of users.values()) {
    if (user.boundCertFingerprint256 === fingerprint256) {
      return user;
    }
  }

  return null;
}

function findUserForCertificate(clientCertificate) {
  if (!clientCertificate) {
    return null;
  }

  return findUserByBoundFingerprint(clientCertificate.fingerprint256);
}

function readSession(req) {
  const cookies = parseCookies(req.headers.cookie);
  const sessionId = cookies[SESSION_COOKIE];
  if (!sessionId) {
    return null;
  }
  const session = sessions.get(sessionId);
  if (!session) {
    return null;
  }
  return { sessionId, ...session };
}

function getClientCertificateIdentity(req) {
  if (!req.socket.encrypted || !req.socket.authorized) {
    return null;
  }

  const peerCert = req.socket.getPeerCertificate?.();
  if (!peerCert || !Object.keys(peerCert).length) {
    return null;
  }

  const fingerprint256 = peerCert.fingerprint256 || null;
  if (!fingerprint256) {
    return null;
  }

  return {
    fingerprint256,
    subject: peerCert.subject || null,
    issuer: peerCert.issuer || null,
    serialNumber: peerCert.serialNumber || null,
    validFrom: peerCert.valid_from || null,
    validTo: peerCert.valid_to || null,
  };
}

function setCookie(res, name, value, options = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`];
  parts.push(`Path=${options.path || "/"}`);
  if (options.httpOnly !== false) {
    parts.push("HttpOnly");
  }
  if (options.sameSite || options.sameSite === "") {
    parts.push(`SameSite=${options.sameSite}`);
  } else {
    parts.push("SameSite=Lax");
  }
  if (options.secure) {
    parts.push("Secure");
  }
  if (options.maxAge !== undefined) {
    parts.push(`Max-Age=${options.maxAge}`);
  }
  const nextCookie = parts.join("; ");
  const existing = res.getHeader("Set-Cookie");
  if (!existing) {
    res.setHeader("Set-Cookie", nextCookie);
    return;
  }
  if (Array.isArray(existing)) {
    res.setHeader("Set-Cookie", [...existing, nextCookie]);
    return;
  }
  res.setHeader("Set-Cookie", [existing, nextCookie]);
}

function clearAutoLoginSuppression(req, res) {
  setCookie(res, AUTOLOGIN_SUPPRESS_COOKIE, "", {
    maxAge: 0,
    secure: req.socket.encrypted,
  });
}

function suppressAutoLoginForFingerprint(req, res, fingerprint256) {
  if (!fingerprint256) {
    clearAutoLoginSuppression(req, res);
    return;
  }

  setCookie(res, AUTOLOGIN_SUPPRESS_COOKIE, fingerprint256, {
    secure: req.socket.encrypted,
  });
}

function getAutoLoginSuppressedFingerprint(req) {
  const cookies = parseCookies(req.headers.cookie);
  return cookies[AUTOLOGIN_SUPPRESS_COOKIE] || "";
}

function getCertificateConflictMessage(user, clientCertificate) {
  if (!clientCertificate?.fingerprint256) {
    return "";
  }

  const fingerprintOwner = findUserByBoundFingerprint(clientCertificate.fingerprint256);
  if (fingerprintOwner && fingerprintOwner.username !== user.username) {
    return "Presented certificate is already bound to a different user";
  }

  if (!user.boundCertFingerprint256) {
    return "Presented certificate is not enrolled for this user";
  }

  if (user.boundCertFingerprint256 && user.boundCertFingerprint256 !== clientCertificate.fingerprint256) {
    return "User is bound to a different client certificate";
  }

  return "";
}

function getSessionCertificateConflictMessage(session, clientCertificate) {
  if (!session?.clientCertificate?.fingerprint256 || !clientCertificate?.fingerprint256) {
    return "";
  }

  if (session.clientCertificate.fingerprint256 !== clientCertificate.fingerprint256) {
    return "Active session is bound to a different client certificate";
  }

  return "";
}

function startSessionForUser(res, req, user, source) {
  const sessionId = createId();
  const clientCertificate = getClientCertificateIdentity(req);
  const conflictMessage = getCertificateConflictMessage(user, clientCertificate);
  if (conflictMessage) {
    throw new Error(conflictMessage);
  }

  const session = {
    username: user.username,
    displayName: user.displayName,
    source,
    createdAt: new Date().toISOString(),
    clientCertificate,
  };
  sessions.set(sessionId, session);
  setCookie(res, SESSION_COOKIE, sessionId, { secure: req.socket.encrypted });
  clearAutoLoginSuppression(req, res);
  return { sessionId, ...session };
}

function clearSession(req, res) {
  const cookies = parseCookies(req.headers.cookie);
  const sessionId = cookies[SESSION_COOKIE];
  if (sessionId) {
    sessions.delete(sessionId);
  }
  setCookie(res, SESSION_COOKIE, "", { maxAge: 0, secure: req.socket.encrypted });
}

function getClientCertEnrollmentUrl(req) {
  return `${getBaseUrl(req)}/mtls/enroll/complete`;
}

function formatClientCertEnrollmentHeader(req, enrollment) {
  return `${getClientCertEnrollmentUrl(req)}; token=${JSON.stringify(enrollment.token)}; ${getBaseUrl(req)}/app`;
}

function redirect(res, location, headers = {}) {
  res.writeHead(302, {
    Location: location,
    ...headers,
  });
  res.end();
}

function redirectAfterLoginSuccess(req, res, session, successMessage) {
  const target = session?.clientCertificate?.fingerprint256 ? "/app" : "/";
  redirect(res, `${target}?flash=${encodeURIComponent(successMessage)}`);
}

function sendJson(res, statusCode, payload, headers = {}) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    ...headers,
  });
  res.end(JSON.stringify(payload, null, 2));
}

function sendText(res, statusCode, text, contentType = "text/plain; charset=utf-8") {
  res.writeHead(statusCode, {
    "Content-Type": contentType,
  });
  res.end(text);
}

function sendHtml(res, statusCode, html) {
  res.writeHead(statusCode, {
    "Content-Type": "text/html; charset=utf-8",
  });
  res.end(html);
}

function encodeFlash(message, type = "info") {
  return `/?flash=${encodeURIComponent(message)}&flashType=${encodeURIComponent(type)}`;
}

function requireSignedInSession(session, res) {
  if (!session) {
    redirect(res, encodeFlash("mTLS sign-in required", "error"));
    return false;
  }
  return true;
}

function requireSessionClientCertificate(req, res, session) {
  if (!requireSignedInSession(session, res)) {
    return false;
  }

  if (!session.clientCertificate?.fingerprint256) {
    redirect(res, encodeFlash("This session is not bound to a client certificate. Sign in again with mTLS.", "error"));
    return false;
  }

  const clientCertificate = getClientCertificateIdentity(req);
  if (!clientCertificate) {
    redirect(res, encodeFlash("Authorized client certificate required for this session.", "error"));
    return false;
  }

  if (clientCertificate.fingerprint256 !== session.clientCertificate.fingerprint256) {
    clearSession(req, res);
    redirect(res, encodeFlash("Client certificate did not match the active session. Signed out.", "error"));
    return false;
  }

  return true;
}

function pruneEnrollmentRequests() {
  const now = Date.now();
  for (const [token, entry] of enrollmentRequests.entries()) {
    if (entry.expiresAtMs <= now) {
      enrollmentRequests.delete(token);
    }
  }
}

function createEnrollmentRequest(session) {
  pruneEnrollmentRequests();
  const now = Date.now();
  const entry = {
    token: createId(),
    username: session.username,
    displayName: session.displayName,
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + ENROLLMENT_TTL_MS).toISOString(),
    expiresAtMs: now + ENROLLMENT_TTL_MS,
  };
  enrollmentRequests.set(entry.token, entry);
  return entry;
}

function readEnrollmentRequest(token) {
  pruneEnrollmentRequests();
  const entry = enrollmentRequests.get(token);
  if (!entry) {
    return null;
  }
  if (entry.expiresAtMs <= Date.now()) {
    enrollmentRequests.delete(token);
    return null;
  }
  return entry;
}

function consumeEnrollmentRequest(token) {
  const entry = readEnrollmentRequest(token);
  if (!entry) {
    return null;
  }
  enrollmentRequests.delete(token);
  return entry;
}

function resolveSigningCaKeyFile() {
  const configuredPath = process.env.TLS_CA_KEY_FILE;
  if (configuredPath && fs.existsSync(configuredPath)) {
    return configuredPath;
  }
  if (fs.existsSync(LOCAL_CA_KEY_FILE)) {
    return LOCAL_CA_KEY_FILE;
  }

  try {
    const caroot = execFileSync("mkcert", ["-CAROOT"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    const mkcertCaKeyFile = path.join(caroot, "rootCA-key.pem");
    return fs.existsSync(mkcertCaKeyFile) ? mkcertCaKeyFile : null;
  } catch {
    return null;
  }
}

function getEnrollmentStatus() {
  const caKeyFile = resolveSigningCaKeyFile();
  const problems = [];
  if (!fs.existsSync(TLS_CERT_FILE) || !fs.existsSync(TLS_KEY_FILE)) {
    problems.push("Run `npm run certs` first so the HTTPS listener has a certificate.");
  }
  if (!fs.existsSync(TLS_CA_FILE)) {
    problems.push("Missing `certs/ca-cert.pem`; rerun `npm run certs`.");
  }
  if (!caKeyFile) {
    problems.push("Could not find a CA private key. Set `TLS_CA_KEY_FILE` or install `mkcert`.");
  }

  return {
    ready: problems.length === 0,
    caKeyFile,
    problems,
  };
}

function formatExecError(error) {
  const stderr = typeof error.stderr === "string" ? error.stderr : error.stderr?.toString?.() || "";
  const stdout = typeof error.stdout === "string" ? error.stdout : error.stdout?.toString?.() || "";
  return stderr.trim() || stdout.trim() || error.message;
}

function signClientCertificate({ csrPem }) {
  const status = getEnrollmentStatus();
  if (!status.ready) {
    throw new Error(status.problems.join(" "));
  }
  if (!csrPem || !csrPem.includes("BEGIN CERTIFICATE REQUEST")) {
    throw new Error("Expected a PEM-encoded certificate signing request.");
  }

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "mtls-demo-enroll-"));
  const csrFile = path.join(tempDir, "client.csr.pem");
  const certFile = path.join(tempDir, "client-cert.pem");
  const extFile = path.join(tempDir, "client.ext");

  try {
    fs.writeFileSync(csrFile, csrPem);
    fs.writeFileSync(extFile, [
      "basicConstraints=CA:FALSE",
      "keyUsage=digitalSignature,keyEncipherment",
      "extendedKeyUsage=clientAuth",
      "subjectKeyIdentifier=hash",
      "authorityKeyIdentifier=keyid,issuer",
    ].join("\n"));

    execFileSync("openssl", [
      "x509",
      "-req",
      "-in",
      csrFile,
      "-CA",
      TLS_CA_FILE,
      "-CAkey",
      status.caKeyFile,
      "-set_serial",
      `0x${crypto.randomBytes(16).toString("hex")}`,
      "-out",
      certFile,
      "-days",
      String(CLIENT_CERT_TTL_DAYS),
      "-sha256",
      "-extfile",
      extFile,
    ], {
      stdio: ["ignore", "pipe", "pipe"],
    });

    const certPem = fs.readFileSync(certFile, "utf8");
    const certificate = new crypto.X509Certificate(certPem);
    const subject = execFileSync("openssl", [
      "x509",
      "-in",
      certFile,
      "-noout",
      "-subject",
    ], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();

    const now = Date.now();
    return {
      certPem,
      fingerprint256: certificate.fingerprint256 || null,
      subject,
      issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + CLIENT_CERT_TTL_DAYS * 24 * 60 * 60 * 1000).toISOString(),
    };
  } catch (error) {
    throw new Error(`OpenSSL failed to sign the CSR: ${formatExecError(error)}`);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

function renderPage({ req, title, content, session, flash }) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <style>
    :root {
      --bg: #f3f4f6;
      --panel: #ffffff;
      --panel-alt: #f8fafc;
      --ink: #111827;
      --accent: #1f2937;
      --line: #d1d5db;
      --muted: #4b5563;
      --ok-bg: #ecfdf5;
      --ok-line: #86efac;
      --warn-bg: #fef2f2;
      --warn-line: #fca5a5;
      --info-bg: #eff6ff;
      --info-line: #93c5fd;
      font-family: "IBM Plex Sans", "Segoe UI", sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      color: var(--ink);
      background: var(--bg);
      min-height: 100vh;
    }
    .shell {
      width: min(1100px, calc(100vw - 32px));
      margin: 0 auto;
      padding: 24px 0 40px;
    }
    .hero {
      display: grid;
      gap: 10px;
      margin-bottom: 16px;
    }
    h1 {
      font-size: clamp(1.8rem, 4vw, 2.6rem);
      line-height: 1.1;
      margin: 0;
      letter-spacing: -0.03em;
    }
    .statusbar {
      display: grid;
      gap: 8px;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      margin-bottom: 8px;
    }
    .pill {
      border: 1px solid var(--line);
      border-radius: 6px;
      padding: 10px 12px;
      background: var(--panel);
      font-size: 0.92rem;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 18px;
    }
    .card h2, .card h3 {
      margin-top: 0;
    }
    .panel-grid {
      display: grid;
      gap: 16px;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
    }
    label {
      display: grid;
      gap: 6px;
      margin-bottom: 12px;
      font-size: 0.95rem;
    }
    input, select, button, textarea {
      font: inherit;
    }
    input {
      width: 100%;
      border: 1px solid var(--line);
      border-radius: 6px;
      padding: 10px 12px;
      background: #fff;
    }
    button, .button {
      appearance: none;
      border: 1px solid var(--accent);
      border-radius: 6px;
      padding: 10px 14px;
      background: var(--accent);
      color: white;
      cursor: pointer;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 44px;
    }
    button.alt, .button.alt {
      background: var(--panel-alt);
      color: var(--ink);
      border-color: var(--line);
    }
    .flash {
      padding: 12px 14px;
      border-radius: 6px;
      margin-bottom: 16px;
      background: var(--info-bg);
      border: 1px solid var(--info-line);
    }
    .flash.error {
      background: var(--warn-bg);
      border-color: var(--warn-line);
    }
    pre {
      overflow: auto;
      padding: 12px;
      border-radius: 6px;
      background: #0f172a;
      color: #e2e8f0;
      font-size: 0.87rem;
    }
    code {
      font-family: "IBM Plex Mono", Consolas, "Liberation Mono", Menlo, monospace;
      overflow-wrap: anywhere;
      word-break: break-word;
    }
    .kv {
      display: grid;
      grid-template-columns: minmax(140px, max-content) 1fr;
      gap: 8px 12px;
    }
    .kv dt {
      color: var(--muted);
    }
    .kv dd {
      min-width: 0;
    }
    .actions {
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
    }
    .small {
      font-size: 0.92rem;
      color: var(--muted);
    }
    .section {
      border: 1px solid var(--line);
      border-radius: 6px;
      background: var(--panel-alt);
      padding: 14px;
    }
    .section h3 {
      margin-bottom: 12px;
    }
    .status-ok {
      background: var(--ok-bg);
      border-color: var(--ok-line);
    }
    .status-warn {
      background: var(--warn-bg);
      border-color: var(--warn-line);
    }
    @media (max-width: 860px) {
      .shell {
        width: min(100vw - 24px, 1120px);
        padding-top: 16px;
      }
    }
  </style>
</head>
<body>
  <main class="shell">
    <section class="hero">
      <div class="statusbar">
        <div class="pill">${req.socket.encrypted ? "HTTPS enabled" : "HTTP only"}</div>
        <div class="pill">${REQUEST_CLIENT_CERT ? `Client certs ${REQUIRE_CLIENT_CERT ? "required" : "requested"}` : "Client certs off"}</div>
        <div class="pill">${session ? `Session active: ${escapeHtml(session.displayName)}` : "No active session"}</div>
      </div>
      <h1>mTLS demo control panel</h1>
    </section>
    ${flash ? `<div class="flash ${flash.type === "error" ? "error" : ""}">${escapeHtml(flash.message)}</div>` : ""}
    <section class="card">
      ${content}
    </section>
  </main>
</body>
</html>`;
}

function sendMtlsSessionResetPage(req, res, {
  message,
  redirectPath = "/",
  title = "Reset mTLS session",
} = {}) {
  const clientCertificate = getClientCertificateIdentity(req);
  clearSession(req, res);
  suppressAutoLoginForFingerprint(req, res, clientCertificate?.fingerprint256 || "");

  const location = redirectPath.startsWith("/")
    ? redirectPath
    : "/";

  const html = renderPage({
    req,
    title,
    session: null,
    content: `
      <h2>Resetting mTLS session</h2>
      <div class="flash">${escapeHtml(message || "The current mTLS session is being reset.")}</div>
      <p class="small">The server is closing the current TLS connection now. Your browser will reconnect on a new TLS session and may prompt for a different certificate.</p>
      <div class="actions">
        <a class="button" href="${escapeHtml(location)}">Continue</a>
      </div>
      <script>
        window.setTimeout(() => {
          window.location.replace(${JSON.stringify(location)});
        }, 400);
      </script>
    `,
  });

  res.shouldKeepAlive = false;
  res.writeHead(200, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Connection": "close",
  });
  res.end(html, () => {
    if (typeof req.socket?.end === "function") {
      req.socket.end();
    }
  });
}

function readFlash(url) {
  const message = url.searchParams.get("flash");
  const type = url.searchParams.get("flashType") || "info";
  return message ? { message, type } : null;
}

function getCertificateIdentity(req) {
  const clientCertificate = getClientCertificateIdentity(req);
  if (!clientCertificate) {
    return null;
  }

  const commonName = clientCertificate.subject?.CN || "";
  const email = clientCertificate.subject?.emailAddress || "";
  const displayName = commonName || email || "mTLS Client";
  const username = email || commonName || clientCertificate.fingerprint256 || "mtls-client";

  return {
    username,
    displayName,
    clientCertificate,
  };
}

function getEnrollmentPreview(req, createToken = false) {
  if (!req.socket.encrypted || getClientCertificateIdentity(req)) {
    return { status: getEnrollmentStatus(), enrollment: null };
  }

  const status = getEnrollmentStatus();
  if (!status.ready || !createToken) {
    return { status, enrollment: null };
  }

  return {
    status,
    enrollment: createEnrollmentRequest(null),
  };
}

function createRequestContext(req, res) {
  const url = new URL(req.url, getBaseUrl(req));
  const clientCertificate = getClientCertificateIdentity(req);
  const certificateUser = findUserForCertificate(clientCertificate);
  let session = readSession(req);
  let flash = readFlash(url);

  const shouldAutoLogin = (req.method === "GET" || req.method === "HEAD")
    && !session
    && clientCertificate
    && certificateUser
    && getAutoLoginSuppressedFingerprint(req) !== clientCertificate.fingerprint256;

  if (shouldAutoLogin) {
    session = startSessionForUser(res, req, certificateUser, "client-certificate");
    if (!flash) {
      flash = {
        message: `Signed in automatically as ${certificateUser.displayName}`,
        type: "info",
      };
    }
  }

  return {
    req,
    res,
    url,
    session,
    flash,
    clientCertificate,
    certificateUser,
    rawBody: null,
  };
}

function composeMiddlewares(middlewares) {
  return async (ctx) => {
    let index = -1;

    async function dispatch(currentIndex) {
      if (currentIndex <= index) {
        throw new Error("Middleware next() called multiple times");
      }

      index = currentIndex;
      const middleware = middlewares[currentIndex];
      if (!middleware || ctx.res.writableEnded) {
        return;
      }

      await middleware(ctx, () => dispatch(currentIndex + 1));
    }

    await dispatch(0);
  };
}

async function bodyMiddleware(ctx, next) {
  ctx.rawBody = await getRequestBody(ctx.req);
  await next();
}

async function requireSessionClientCertificateMiddleware(ctx, next) {
  if (!requireSessionClientCertificate(ctx.req, ctx.res, ctx.session)) {
    return;
  }
  await next();
}

async function requireHttpsApiMiddleware(ctx, next) {
  if (!ctx.req.socket.encrypted) {
    sendText(ctx.res, 400, "TLS enrollment submission requires HTTPS.\n");
    return;
  }
  await next();
}

function renderHome(req, session, flash, enrollmentPreview) {
  const clientIdentity = getCertificateIdentity(req);
  const certificateUser = findUserForCertificate(clientIdentity?.clientCertificate || null);
  const currentUser = session ? getUserByUsername(session.username) : null;
  const canEnrollCert = !!session
    && session.source !== "client-certificate"
    && !session.clientCertificate?.fingerprint256
    && !clientIdentity
    && !currentUser?.boundCertFingerprint256;
  const sessionBoundToClientCert = !!session?.clientCertificate?.fingerprint256;
  const hasMatchingSession = sessionBoundToClientCert
    && clientIdentity
    && session.clientCertificate.fingerprint256 === clientIdentity.clientCertificate.fingerprint256;
  const content = `
    <h2>Current state</h2>
    <div class="panel-grid">
      <section class="section ${clientIdentity ? "status-ok" : "status-warn"}">
        <h3>Client certificate</h3>
        <dl class="kv">
          <dt>Presented</dt><dd>${clientIdentity ? "Yes" : "No"}</dd>
          <dt>Authorized</dt><dd>${req.socket.authorized ? "Yes" : "No"}</dd>
          <dt>Identity</dt><dd>${escapeHtml(clientIdentity?.displayName || "Unavailable")}</dd>
          <dt>User match</dt><dd>${escapeHtml(certificateUser?.displayName || "None")}</dd>
          <dt>Fingerprint</dt><dd><code>${escapeHtml(clientIdentity?.clientCertificate?.fingerprint256 || "None")}</code></dd>
        </dl>
      </section>
      <section class="section ${hasMatchingSession ? "status-ok" : "status-warn"}">
        <h3>Bound session</h3>
        ${session ? `
          <dl class="kv">
            <dt>User</dt><dd>${escapeHtml(session.displayName)}</dd>
            <dt>Source</dt><dd>${escapeHtml(session.source)}</dd>
            <dt>Created</dt><dd>${escapeHtml(session.createdAt)}</dd>
            <dt>Match</dt><dd>${hasMatchingSession ? "Current certificate matches session" : "Session does not match this certificate"}</dd>
          </dl>
        ` : `
          <p class="small">No session cookie is active.</p>
          <form method="post" action="/login/password" style="margin-top:12px;">
            <label>Username
              <input name="username" autocomplete="username" placeholder="alice@example.com">
            </label>
            <label>Password
              <input type="password" name="password" autocomplete="current-password" placeholder="password123">
            </label>
            <button type="submit">Log in</button>
          </form>
          <p class="small" style="margin-bottom:0;">Users: <code>alice@example.com</code>, <code>bob@example.com</code>, <code>demo</code>.</p>
        `}
      </section>
    </div>
    <div class="actions" style="margin-top:20px;">
      ${!req.socket.encrypted ? "" : clientIdentity
        ? (hasMatchingSession
          ? `<a class="button" href="/app">Open protected app</a>`
          : (!session && certificateUser
            ? `<form method="post" action="/login/cert"><button type="submit">Sign in with certificate</button></form>`
            : ""))
        : (canEnrollCert
          ? `<form method="post" action="/enroll-cert"><button type="submit">Enroll cert</button></form>`
          : "")}
      ${clientIdentity ? `<form method="post" action="/mtls/end"><button class="alt" type="submit">End mTLS session</button></form>` : ""}
      ${session ? `<form method="post" action="/logout"><button class="alt" type="submit">Clear session</button></form>` : ""}
    </div>
    ${!clientIdentity && !enrollmentPreview.status.ready ? `
      <div class="flash error" style="margin-top:16px;">
        ${escapeHtml(enrollmentPreview.status.problems.join(" "))}
      </div>
    ` : ""}
  `;

  return renderPage({
    req,
    title: "mTLS Demo",
    content,
    session,
    flash,
  });
}

function renderProtectedApp(req, session) {
  const clientIdentity = getCertificateIdentity(req);
  const certificateUser = findUserForCertificate(clientIdentity?.clientCertificate || null);
  const content = `
    <h2>Current state</h2>
    <div class="flash">You are logged in to the protected site.</div>
    <div class="panel-grid">
      <section class="section status-ok">
        <h3>Client certificate</h3>
        <dl class="kv">
          <dt>Presented</dt><dd>${clientIdentity ? "Yes" : "No"}</dd>
          <dt>Authorized</dt><dd>${req.socket.authorized ? "Yes" : "No"}</dd>
          <dt>Identity</dt><dd>${escapeHtml(clientIdentity?.displayName || "Unavailable")}</dd>
          <dt>User match</dt><dd>${escapeHtml(certificateUser?.displayName || "None")}</dd>
          <dt>Fingerprint</dt><dd><code>${escapeHtml(clientIdentity?.clientCertificate?.fingerprint256 || "None")}</code></dd>
        </dl>
      </section>
      <section class="section status-ok">
        <h3>Bound session</h3>
        <dl class="kv">
          <dt>User</dt><dd>${escapeHtml(session.displayName)}</dd>
          <dt>Source</dt><dd>${escapeHtml(session.source)}</dd>
          <dt>Created</dt><dd>${escapeHtml(session.createdAt)}</dd>
          <dt>Match</dt><dd>Current certificate matches session</dd>
        </dl>
      </section>
    </div>
    <div class="actions" style="margin-top:16px;">
      <a class="button alt" href="/">Home</a>
      <form method="post" action="/logout"><button type="submit">Clear session</button></form>
    </div>
  `;

  return renderPage({
    req,
    title: "Protected app",
    content,
    session,
  });
}

async function handleHome(ctx) {
  const enrollmentPreview = getEnrollmentPreview(ctx.req);
  sendHtml(ctx.res, 200, renderHome(ctx.req, ctx.session, ctx.flash, enrollmentPreview));
}

async function handleEnrollCert(ctx) {
  if (!ctx.req.socket.encrypted) {
    redirect(ctx.res, encodeFlash("Certificate enrollment requires HTTPS", "error"));
    return;
  }

  if (!ctx.session) {
    redirect(ctx.res, encodeFlash("Log in with username and password before enrolling a certificate", "error"));
    return;
  }

  if (ctx.session.source === "client-certificate" || ctx.session.clientCertificate?.fingerprint256) {
    redirect(ctx.res, encodeFlash("Certificate enrollment requires a non-certificate login session", "error"));
    return;
  }

  if (getClientCertificateIdentity(ctx.req)) {
    redirect(ctx.res, encodeFlash("A client certificate is already active on this connection", "info"));
    return;
  }

  const user = getUserByUsername(ctx.session.username);
  if (!user) {
    redirect(ctx.res, encodeFlash("Active session user is invalid", "error"));
    return;
  }

  if (user.boundCertFingerprint256) {
    redirect(ctx.res, encodeFlash("User already has a bound client certificate", "error"));
    return;
  }

  const enrollmentPreview = {
    status: getEnrollmentStatus(),
    enrollment: null,
  };
  if (!enrollmentPreview.status.ready || !enrollmentPreview.enrollment) {
    if (!enrollmentPreview.status.ready) {
      redirect(ctx.res, encodeFlash(enrollmentPreview.status.problems.join(" "), "error"));
      return;
    }
    enrollmentPreview.enrollment = createEnrollmentRequest(ctx.session);
  }

  ctx.res.writeHead(200, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Client-Cert-Enrollment": formatClientCertEnrollmentHeader(ctx.req, enrollmentPreview.enrollment),
  });
  ctx.res.end(renderHome(ctx.req, ctx.session, {
    message: "Enrollment requested. This response includes a one-time Client-Cert-Enrollment header.",
    type: "info",
  }, enrollmentPreview));
}

async function handleHealth(ctx) {
  const clientCertificate = getClientCertificateIdentity(ctx.req);
  sendJson(ctx.res, 200, {
    ok: true,
    protocol: ctx.req.socket.encrypted ? "https" : "http",
    hasSession: !!ctx.session,
    sessionClientCertBound: !!ctx.session?.clientCertificate?.fingerprint256,
    sessionClientCertFingerprint256: ctx.session?.clientCertificate?.fingerprint256 || null,
    clientCertRequested: REQUEST_CLIENT_CERT,
    clientCertRequired: REQUIRE_CLIENT_CERT,
    clientCertAuthorized: ctx.req.socket.authorized || false,
    presentedClientCertFingerprint256: clientCertificate?.fingerprint256 || null,
    sessionMatchesPresentedClientCert: ctx.session?.clientCertificate?.fingerprint256
      ? ctx.session.clientCertificate.fingerprint256 === clientCertificate?.fingerprint256
      : null,
    now: new Date().toISOString(),
  });
}

async function handleEndMtlsSession(ctx) {
  if (!ctx.req.socket.encrypted) {
    redirect(ctx.res, encodeFlash("mTLS session reset requires HTTPS", "error"));
    return;
  }

  if (!getClientCertificateIdentity(ctx.req)) {
    redirect(ctx.res, encodeFlash("No active client certificate is attached to this TLS session", "error"));
    return;
  }

  sendMtlsSessionResetPage(ctx.req, ctx.res, {
    message: "The current mTLS session has been ended. Reconnecting now.",
    redirectPath: "/",
  });
}

async function handlePasswordLogin(ctx) {
  const form = parseForm(ctx.rawBody);
  const user = getUserByUsername(form.username);
  if (!user || user.password !== form.password) {
    redirect(ctx.res, encodeFlash("Invalid username or password", "error"));
    return;
  }

  const clientCertificate = getClientCertificateIdentity(ctx.req);
  const sessionConflictMessage = getSessionCertificateConflictMessage(ctx.session, clientCertificate);
  if (sessionConflictMessage) {
    sendMtlsSessionResetPage(ctx.req, ctx.res, {
      message: `${sessionConflictMessage}. The current mTLS session has been ended so you can reconnect without this certificate or choose a different one.`,
      redirectPath: encodeFlash(sessionConflictMessage, "error"),
    });
    return;
  }

  const certificateConflictMessage = getCertificateConflictMessage(user, clientCertificate);
  if (certificateConflictMessage) {
    if (clientCertificate) {
      sendMtlsSessionResetPage(ctx.req, ctx.res, {
        message: `${certificateConflictMessage}. The current mTLS session has been ended so you can reconnect without this certificate or choose a different one.`,
        redirectPath: encodeFlash(certificateConflictMessage, "error"),
      });
      return;
    }
    redirect(ctx.res, encodeFlash(certificateConflictMessage, "error"));
    return;
  }

  const nextSession = startSessionForUser(ctx.res, ctx.req, user, "password");
  redirectAfterLoginSuccess(ctx.req, ctx.res, nextSession, "Signed in with password");
}

async function handleCertificateLogin(ctx) {
  if (!ctx.req.socket.encrypted) {
    redirect(ctx.res, encodeFlash("Certificate sign-in requires HTTPS", "error"));
    return;
  }

  const clientCertificate = getClientCertificateIdentity(ctx.req);
  if (!clientCertificate) {
    redirect(ctx.res, encodeFlash("Authorized client certificate required", "error"));
    return;
  }

  const sessionConflictMessage = getSessionCertificateConflictMessage(ctx.session, clientCertificate);
  if (sessionConflictMessage) {
    sendMtlsSessionResetPage(ctx.req, ctx.res, {
      message: `${sessionConflictMessage}. The current mTLS session has been ended so you can reconnect and choose a different certificate.`,
      redirectPath: encodeFlash(sessionConflictMessage, "error"),
    });
    return;
  }

  const user = findUserForCertificate(clientCertificate);
  if (!user) {
    sendMtlsSessionResetPage(ctx.req, ctx.res, {
      message: "Presented certificate does not match a known user. The current mTLS session has been ended so you can reconnect and choose a different certificate.",
      redirectPath: encodeFlash("Presented certificate does not match a known user", "error"),
    });
    return;
  }

  const nextSession = startSessionForUser(ctx.res, ctx.req, user, "client-certificate");
  redirectAfterLoginSuccess(ctx.req, ctx.res, nextSession, "Signed in with certificate");
}

async function handleProtectedApp(ctx) {
  sendHtml(ctx.res, 200, renderProtectedApp(ctx.req, ctx.session));
}

async function handleClientCertEnrollmentComplete(ctx) {
  const token = getBearerToken(ctx.req);
  if (!token) {
    sendText(ctx.res, 401, "Enrollment requires Authorization: Bearer <token>.\n");
    return;
  }

  const enrollment = readEnrollmentRequest(token);
  if (!enrollment) {
    sendText(ctx.res, 401, "Enrollment token is invalid, expired, or already used.\n");
    return;
  }

  const signedCert = signClientCertificate({
    csrPem: String(ctx.rawBody || "").trim(),
  });
  const user = getUserByUsername(enrollment.username);
  if (!user) {
    throw new Error("Enrollment token is bound to an unknown user.");
  }

  const existingOwner = findUserByBoundFingerprint(signedCert.fingerprint256);
  if (existingOwner && existingOwner.username !== user.username) {
    throw new Error("Issued certificate fingerprint is already bound to a different user.");
  }

  if (user.boundCertFingerprint256 && user.boundCertFingerprint256 !== signedCert.fingerprint256) {
    throw new Error("User is already bound to a different client certificate.");
  }

  user.boundCertFingerprint256 = signedCert.fingerprint256;
  consumeEnrollmentRequest(token);

  sendJson(ctx.res, 200, {
    certificate: signedCert.certPem,
    encoding: "pem",
    name: enrollment.username
  }, {
    "Cache-Control": "no-store",
  });
}

async function handleLogout(ctx) {
  const clientCertificate = getClientCertificateIdentity(ctx.req);
  clearSession(ctx.req, ctx.res);
  suppressAutoLoginForFingerprint(ctx.req, ctx.res, clientCertificate?.fingerprint256 || "");
  redirect(ctx.res, "/?flash=Logged%20out");
}

function sendNotFound(ctx) {
  sendHtml(ctx.res, 404, renderPage({
    req: ctx.req,
    title: "Not found",
    session: ctx.session,
    content: `
      <h2>Not found</h2>
      <p>The path <code>${escapeHtml(ctx.url.pathname)}</code> does not exist.</p>
      <a class="button alt" href="/">Back home</a>
    `,
  }));
}

const routes = [
  { method: "GET", path: "/", handler: handleHome },
  { method: "GET", path: "/health", handler: handleHealth },
  { method: "POST", path: "/enroll-cert", handler: handleEnrollCert },
  { method: "POST", path: "/mtls/end", handler: handleEndMtlsSession },
  { method: "POST", path: "/login/password", middlewares: [bodyMiddleware], handler: handlePasswordLogin },
  { method: "POST", path: "/login/cert", handler: handleCertificateLogin },
  {
    method: "GET",
    path: "/app",
    middlewares: [requireSessionClientCertificateMiddleware],
    handler: handleProtectedApp,
  },
  {
    method: "POST",
    path: "/mtls/enroll/complete",
    middlewares: [requireHttpsApiMiddleware, bodyMiddleware],
    handler: handleClientCertEnrollmentComplete,
  },
  { method: "POST", path: "/logout", handler: handleLogout },
];

async function route(req, res) {
  const ctx = createRequestContext(req, res);
  const matchedRoute = routes.find((routeEntry) => (
    routeEntry.method === req.method && routeEntry.path === ctx.url.pathname
  ));

  if (!matchedRoute) {
    sendNotFound(ctx);
    return;
  }

  const runRoute = composeMiddlewares([
    ...(matchedRoute.middlewares || []),
    matchedRoute.handler,
  ]);

  await runRoute(ctx);
}

function createHandler() {
  return async (req, res) => {
    try {
      await route(req, res);
    } catch (error) {
      console.error(error);
      sendHtml(res, 500, renderPage({
        req,
        title: "Server error",
        session: readSession(req),
        content: `
          <h2>Server error</h2>
          <p>${escapeHtml(error.message)}</p>
          <a class="button alt" href="/">Back home</a>
        `,
      }));
    }
  };
}

function startServers() {
  const handler = createHandler();
  http.createServer(handler).listen(HTTP_PORT, HOST, () => {
    console.log(`HTTP server listening on http://${HOST}:${HTTP_PORT}`);
  });

  if (fs.existsSync(TLS_KEY_FILE) && fs.existsSync(TLS_CERT_FILE)) {
    const tlsOptions = {
      key: fs.readFileSync(TLS_KEY_FILE),
      cert: fs.readFileSync(TLS_CERT_FILE),
    };

    if (REQUEST_CLIENT_CERT) {
      tlsOptions.requestCert = true;
      tlsOptions.rejectUnauthorized = REQUIRE_CLIENT_CERT;
      if (fs.existsSync(TLS_CA_FILE)) {
        tlsOptions.ca = fs.readFileSync(TLS_CA_FILE);
      } else {
        console.log("Client cert mode enabled without certs/ca-cert.pem; peer certs may not validate.");
      }
    }

    https.createServer(tlsOptions, handler).listen(HTTPS_PORT, HOST, () => {
      console.log(`HTTPS server listening on https://${HOST}:${HTTPS_PORT}`);
    });
  } else {
    console.log("HTTPS disabled. Generate certs with `npm run certs` to enable https://localhost.");
  }
}

startServers();
