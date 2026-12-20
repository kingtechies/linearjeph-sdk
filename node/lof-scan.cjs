"use strict";
/**
 * LOF scanner: static heuristics over a project directory that produce the `lof.manifest/1` manifest
 * (docs/lof/CONTRACT.md section 5). The manifest holds counts, booleans, file paths, line numbers and column or
 * variable names. It never contains source text, and matched secrets are only counted, never kept.
 * Limits: skips node_modules/.git/vendor/venv/dist/build..., files over 1 MB, symlinks, at most 20,000 files.
 */
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const MAX_FILES = 20000, MAX_BYTES = 1024 * 1024;
const SKIP_DIRS = new Set(["node_modules", ".git", "vendor", "venv", ".venv", "env", "dist", "build", "__pycache__", ".next", ".nuxt", ".svelte-kit",
  "target", "coverage", ".tox", ".cache", "site-packages", ".idea", ".vscode", ".gradle", "Pods", "bower_components", ".terraform", ".mypy_cache",
  ".pytest_cache", ".turbo", "out", ".dart_tool", ".pub-cache"]);
const LOCKFILES = new Set(["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "poetry.lock", "Pipfile.lock", "uv.lock", "go.sum", "composer.lock", "Gemfile.lock"]);
const LANG = { js: "javascript", jsx: "javascript", mjs: "javascript", cjs: "javascript", ts: "typescript", tsx: "typescript", py: "python", go: "go",
  php: "php", rb: "ruby", java: "java", kt: "kotlin", kts: "kotlin", sql: "sql", prisma: "prisma", rs: "rust", cs: "csharp", dart: "dart", swift: "swift" };
const CODE_EXT = new Set(["js", "jsx", "mjs", "cjs", "ts", "tsx", "py", "go", "php", "rb", "java", "kt", "kts", "rs", "cs", "dart", "swift", "vue", "svelte", "scala"]);
const TEXT_EXT = new Set([...CODE_EXT, "sql", "prisma", "json", "yml", "yaml", "toml", "ini", "cfg", "conf", "xml", "tf", "properties", "gradle", "env", "erb",
  "ejs", "html", "txt", "lock", "mod"]);
const TEXT_NAMES = new Set(["Dockerfile", "Gemfile", "Pipfile", "Procfile", "nginx.conf", "Caddyfile", "Rakefile"]);

const AMOUNT_NAME = /(amount|balance|price|fee|total|charge|cost|payout|commission)/i;
const FLOAT_SQL = "(?:float(?:4|8|\\(\\d+\\))?|double(?:\\s+precision)?|real)";

const SECRET_RES = [
  /\bAKIA[0-9A-Z]{16}\b/g, /\bsk_live_[0-9A-Za-z]{16,}/g, /\brk_live_[0-9A-Za-z]{16,}/g, /\bghp_[A-Za-z0-9]{30,}/g, /\bgithub_pat_[A-Za-z0-9_]{40,}/g,
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g, /\bxox[baprs]-[A-Za-z0-9-]{10,}/g, /\bAIza[0-9A-Za-z_-]{35}/g,
  /\bljk_[a-z0-9]{8}_[A-Za-z0-9_-]{20,}/g, /\bljp_sk_[A-Za-z0-9_-]{20,}/g, /\bFLWSECK-[0-9a-f]{20,}/g, /\bsk-ant-[A-Za-z0-9_-]{20,}/g,
  /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g,
];

const hasPin = (s) => /(?:^|[^A-Za-z])pin(?![a-z])/i.test(s) || /[a-z]Pin(?![a-z])/.test(s) || /[a-z]PIN(?![A-Za-z])/.test(s);
const hasPassword = (s) => /pass(?:word|wd)|\bpwd\b|passphrase/i.test(s);

const HASH_LIBS = [
  ["bcrypt", /\bbcrypt(?:js|js)?\b|BCryptPasswordEncoder|\bBCrypt\.|PASSWORD_BCRYPT|bcrypt\.GenerateFromPassword|Digest::BCrypt|BCryptPasswordHasher|BCrypt\.Net/],
  ["argon2", /\bargon2(?:id|i)?\b|PASSWORD_ARGON2|Argon2PasswordEncoder|Argon2PasswordHasher|x\/crypto\/argon2|argon2-cffi|Konscious\.Security/i],
  ["scrypt", /\bscrypt(?:Sync)?\b|SCryptPasswordEncoder|x\/crypto\/scrypt/],
  ["pbkdf2", /\bpbkdf2(?:Sync)?\b|PBKDF2|Rfc2898DeriveBytes|pbkdf2_hmac/i],
];
const WEAK_RE = /createHash\(\s*['"](md5|sha1)['"]|hashlib\.(md5|sha1)\b|\b(md5|sha1)\s*\(|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|Digest::(?:MD5|SHA1)|\b(md5|sha1)\.(?:New|Sum)\b|DigestUtils\.(md5|sha1)\w*|crypto\.(md5|sha1)\b|MD5\.Create|SHA1\.Create/i;

const FRAMEWORKS = [
  ["express", /"express"/], ["fastify", /"fastify"/], ["koa", /"koa"/], ["nextjs", /"next"/], ["nestjs", /"@nestjs\/core"/], ["hapi", /"@hapi\/hapi"/],
  ["prisma", /"(?:prisma|@prisma\/client)"/], ["django", /^\s*django\b|"django"|\bdjango[=<>~ ]/im], ["flask", /^\s*flask\b|"flask"/im],
  ["fastapi", /^\s*fastapi\b|"fastapi"/im], ["laravel", /laravel\/framework/], ["symfony", /symfony\/framework-bundle/], ["rails", /^\s*gem ['"]rails['"]/m],
  ["gin", /gin-gonic\/gin/], ["echo", /labstack\/echo/], ["fiber", /gofiber\/fiber/], ["chi", /go-chi\/chi/], ["spring-boot", /spring-boot|org\.springframework\.boot/],
  ["flutter", /^\s*flutter:/m],
];

// ------------------------------------------------------------------------------------------------ file walk
function walk(root) {
  const files = [];
  const rec = (dir) => {
    let ents;
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch (_) { return; }
    ents.sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const e of ents) {
      if (files.length >= MAX_FILES) return;
      if (e.isSymbolicLink()) continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) rec(full); continue; }
      if (!e.isFile()) continue;
      files.push(full);
    }
  };
  rec(root);
  return files;
}
const extOf = (f) => { const b = path.basename(f); const i = b.lastIndexOf("."); return i <= 0 ? "" : b.slice(i + 1).toLowerCase(); };
function isTextFile(f) {
  const b = path.basename(f);
  if (LOCKFILES.has(b) || /\.min\.(js|css)$/.test(b) || b.endsWith(".map")) return false;
  return TEXT_EXT.has(extOf(f)) || TEXT_NAMES.has(b) || b.startsWith(".env");
}
const isTestPath = (rel) => /(^|\/)(tests?|__tests__|spec|specs|e2e|mocks?|__mocks__|fixtures?)(\/|$)|\.(test|spec)\.[a-z]+$|_test\.(go|py)$/i.test(rel);
const isExample = (rel) => /\.(example|sample|template|dist)$|\.(example|sample)\./i.test(rel) || /(^|\/)\.env\.(example|sample)$/.test(rel);

// ------------------------------------------------------------------------------------------------ analysis
function newState() {
  return {
    languages: new Set(), frameworks: new Set(), floats: [], password: new Set(), pin: new Set(), weak: new Set(), secrets: 0,
    cookieSites: [], cors: false, rate: false, idem: false, debit: false, credit: false, ledgerWord: false, mfa: false, webhookSig: false, audit: false,
    fieldEnc: false, tlsVersions: [], hsts: false, csp: false, hstsOff: false, cspOff: false, logsPii: false, sqlConcat: 0, debug: false, files: 0,
  };
}

function addFloat(st, rel, line, field, type, table, source) {
  if (!AMOUNT_NAME.test(field)) return;
  st.floats.push({ file: rel, line, field, type, table: table || null, source });
}

function scanFile(st, rel, text) {
  const ext = extOf(rel), base = path.basename(rel);
  const lines = text.split(/\r?\n/);
  const code = CODE_EXT.has(ext);
  const test = isTestPath(rel), example = isExample(rel);
  if (LANG[ext] && !test) st.languages.add(LANG[ext]);

  for (const re of SECRET_RES) { re.lastIndex = 0; const m = text.match(re); if (m) st.secrets += m.length; }

  const flat = text;
  if (/\bhelmet\s*\(/.test(flat)) { if (!/hsts\s*:\s*false/.test(flat)) st.hsts = true; if (!/contentSecurityPolicy\s*:\s*false/.test(flat)) st.csp = true; }
  if (/Strict-Transport-Security|SECURE_HSTS_SECONDS\s*=\s*[1-9]|\bhsts\s*\(|httpStrictTransportSecurity|\.hsts\(|HeaderMiddleware.*hsts/i.test(flat)) st.hsts = true;
  if (/Content-Security-Policy|\bCSP_[A-Z_]+\s*=|contentSecurityPolicy\s*:\s*\{|contentSecurityPolicy\(|\bcsp\s*\(|CONTENT_SECURITY_POLICY|headers\(\)\.contentSecurityPolicy/i.test(flat)) st.csp = true;
  if (/express-rate-limit|rate-limiter-flexible|@fastify\/rate-limit|@nestjs\/throttler|ThrottlerGuard|\brateLimit\s*\(|express-slow-down|django[_-]?ratelimit|DEFAULT_THROTTLE_CLASSES|throttle_classes|flask_limiter|\bslowapi\b|x\/time\/rate|ulule\/limiter|tollbooth|ThrottleRequests|throttle:\d|Rack::Attack|rack-attack|bucket4j|RateLimiter|limit_req\b|rate_limit/i.test(flat)) st.rate = true;
  if (/idempotency[-_ ]?key|idempotencyKey|x-idempotency/i.test(flat)) st.idem = true;
  if (/\b(totp|hotp|2fa|mfa|two[-_]?factor)\b|speakeasy|otplib|\botpauth\b|pyotp|django[_-]otp|google2fa|\bROTP\b|devise-two-factor|samstevens\.totp|pquerna\/otp|simplewebauthn/i.test(flat)) st.mfa = true;
  if (/\baudit[_-]?(log|trail|event)s?\b|AuditLog|auditLog/i.test(flat)) st.audit = true;
  if (/aes-(?:256|128)-gcm|AES\/GCM|cryptography\.fernet|\bFernet\b|crypto\/aes|cipher\.NewGCM|openssl_encrypt|attr_encrypted|lockbox|\bencrypts\s+:|django-cryptography|EncryptedField|sodium_crypto_secretbox|\bsecretbox\b|lofe1|ActiveSupport::MessageEncryptor/i.test(flat)) st.fieldEnc = true;
  if (/webhook/i.test(flat) && /signature/i.test(flat) && /createHmac|hmac\.new|hash_hmac|hmac\.New|Hmac(?:SHA|Sha)|OpenSSL::HMAC|constructEvent|verif(?:y|ication)\w*(?:signature|webhook)|verifyWebhook|verify_webhook|timingSafeEqual|compare_digest|hash_equals|ConstantTimeCompare/i.test(flat)) st.webhookSig = true;
  if (!test && (/\bdebit\w*\b/i.test(flat) && /\bcredit\w*\b/i.test(flat)) && /ledger|journal|posting|entries/i.test(flat) && ext !== "md") { st.debit = true; st.credit = true; }
  if (/\b(?:ledger|journal)_?(?:entr(?:y|ies)|lines?|postings?)?\b/i.test(base)) st.ledgerWord = true;

  // tls minimum version
  for (const line of lines) {
    if (!/(minVersion|min_version|MinVersion|minimum_version|ssl_protocols|ssl_version|ssl_min_protocol|SSLProtocol|tls_min|TLS_MIN|TLSVersion)/.test(line)) continue;
    for (const m of line.matchAll(/TLS(?:v|Version\.TLSv)?[ _]?1[._]([0-3])|VersionTLS1([0-3])/g)) st.tlsVersions.push(Number(m[1] ?? m[2]));
  }

  // framework hints from manifests
  if (/^(package\.json|requirements.*\.txt|pyproject\.toml|Pipfile|composer\.json|Gemfile|go\.mod|pom\.xml|build\.gradle(\.kts)?|pubspec\.yaml)$/.test(base)) {
    for (const [n, re] of FRAMEWORKS) if (re.test(text)) st.frameworks.add(n);
  }

  let sqlTable = null, prismaModel = null, prismaMap = null, djangoClass = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const ln = i + 1;
    const trimmed = line.trim();
    const comment = /^(\/\/|#|\*|\/\*|--)/.test(trimmed);

    // ---- float money
    if (ext === "sql") {
      const ct = /\bcreate\s+(?:temp(?:orary)?\s+)?table\s+(?:if\s+not\s+exists\s+)?[`"[]?([\w.]+)[`"\]]?/i.exec(line);
      if (ct) sqlTable = ct[1];
      const at = /\balter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?[`"[]?([\w.]+)[`"\]]?/i.exec(line);
      if (at) sqlTable = at[1];
      const col = new RegExp("^\\s*(?:add\\s+(?:column\\s+)?(?:if\\s+not\\s+exists\\s+)?)?[`\"\\[]?(\\w+)[`\"\\]]?\\s+(" + FLOAT_SQL + ")\\b", "i").exec(line);
      if (col && !/^(create|alter|primary|foreign|constraint|unique|index|key)$/i.test(col[1])) addFloat(st, rel, ln, col[1], col[2].toUpperCase().replace(/\s+/g, " "), sqlTable, "sql");
      const add2 = new RegExp("\\badd\\s+(?:column\\s+)?(?:if\\s+not\\s+exists\\s+)?[`\"\\[]?(\\w+)[`\"\\]]?\\s+(" + FLOAT_SQL + ")\\b", "i").exec(line);
      if (add2 && !col) addFloat(st, rel, ln, add2[1], add2[2].toUpperCase().replace(/\s+/g, " "), sqlTable, "sql");
      if (ct && /\bend\b/i.test(line)) sqlTable = null;
    } else if (ext === "prisma") {
      const mo = /^\s*model\s+(\w+)\s*\{/.exec(line);
      if (mo) { prismaModel = mo[1]; prismaMap = null; }
      const mp = /@@map\(\s*"([^"]+)"/.exec(line);
      if (mp) { prismaMap = mp[1]; for (const f of st.floats) if (f.source === "prisma" && f.file === rel && f.table === prismaModel) f.table = prismaMap; }
      const fl = /^\s*(\w+)\s+Float\??(?:\s|$|@)/.exec(line);
      if (fl && prismaModel) addFloat(st, rel, ln, fl[1], "Float", prismaMap || prismaModel, "prisma");
      if (/^\s*\}/.test(line)) { prismaModel = null; prismaMap = null; }
    } else if (code && !comment) {
      if (ext === "py") {
        const cl = /^class\s+(\w+)\s*\(/.exec(line);
        if (cl) djangoClass = cl[1];
        const df = /^\s*(\w+)\s*=\s*(?:models\.)?FloatField\(/.exec(line);
        if (df) addFloat(st, rel, ln, df[1], "FloatField", djangoClass, "django");
        const sa = /^\s*(\w+)\s*=\s*(?:\w+\.)?(?:mapped_column|Column)\(\s*(?:\w+\.)?(Float|REAL|FLOAT|Double)\b/.exec(line);
        if (sa) addFloat(st, rel, ln, sa[1], sa[2], djangoClass, "sqlalchemy");
        const pf = /\bfloat\(\s*([\w.\[\]'"]+)\s*\)/.exec(line);
        if (pf) addFloat(st, rel, ln, lastName(pf[1]), "float()", null, "code");
      }
      if (/^(js|jsx|mjs|cjs|ts|tsx|vue|svelte)$/.test(ext)) {
        for (const m of line.matchAll(/\bparseFloat\(\s*([\w.$\[\]'"]+?)\s*[,)]/g)) addFloat(st, rel, ln, lastName(m[1]), "parseFloat", null, "code");
      }
      if (ext === "java" || ext === "kt" || ext === "kts") {
        const jf = /\b(?:private|public|protected|final|static|\s)*\b(double|float|Double|Float)\s+(\w+)\s*(?:[;=,)])/.exec(line);
        if (jf) addFloat(st, rel, ln, jf[2], jf[1], null, "java");
        const kf = /\bva[lr]\s+(\w+)\s*:\s*(Double|Float)\b/.exec(line);
        if (kf) addFloat(st, rel, ln, kf[1], kf[2], null, "java");
      }
      if (ext === "go") {
        const gf = /^\s*(\w+)\s+(float64|float32)\b/.exec(line);
        if (gf) addFloat(st, rel, ln, gf[1], gf[2], null, "go");
      }
      if (ext === "php" || ext === "rb") {
        const lf = /->(float|double)\(\s*['"](\w+)['"]/.exec(line) || /\bt\.(float|double)\s+:(\w+)/.exec(line);
        if (lf) addFloat(st, rel, ln, lf[2], lf[1], null, ext === "php" ? "laravel" : "rails");
        const pc = /\(float\)\s*\$?([\w>-]+)/.exec(line);
        if (pc) addFloat(st, rel, ln, lastName(pc[1]), "(float)", null, "code");
      }
    }

    if (comment) continue;

    // ---- hashing
    for (const [name, re] of HASH_LIBS) {
      if (!code || !re.test(line)) continue;
      const win = lines.slice(Math.max(0, i - 3), i + 4).join("\n") + " " + base;
      const label = name === "argon2" && /argon2id/i.test(win) ? "argon2id" : name;
      const pin = hasPin(win), pw = hasPassword(win);
      if (pin) st.pin.add(label);
      if (pw || !pin) st.password.add(label);
    }
    const wk = WEAK_RE.exec(line);
    if (wk) {
      const win = lines.slice(Math.max(0, i - 3), i + 4).join("\n");
      if (hasPassword(win) || hasPin(win)) st.weak.add((wk[1] || wk[2] || wk[3] || wk[4] || wk[5] || wk[6] || "md5").toLowerCase().replace(/^sha-?1$/, "sha1"));
    }

    // ---- cookies, cors, debug, logs, sql
    if (!test) cookieLine(st, lines, i, line);
    if (/Access-Control-Allow-Origin['"]?\s*[,:=]?\s*['"]?\s*\*|\borigin\s*:\s*['"]\*['"]|\bcors\(\s*\)|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|allow_origins\s*=\s*\[\s*['"]\*['"]|AllowAllOrigins\s*:\s*true|AllowOrigins\s*:\s*\[\]string\{\s*"\*"|@CrossOrigin\(\s*(?:origins\s*=\s*)?"\*"\s*\)|allowedOrigins\(\s*"\*"/i.test(line) && !test) st.cors = true;

    if (!test && !example) {
      if (/^\s*DEBUG\s*=\s*True\b|\bapp\.debug\s*=\s*True|\.run\([^)]*debug\s*=\s*True|^\s*APP_DEBUG\s*=\s*true|^\s*debug\s*=\s*true\s*$|\bconfig\.debug\s*=\s*true|^\s*FLASK_DEBUG\s*=\s*1|^\s*NODE_ENV\s*=\s*development|display_errors\s*=\s*(On|1)/i.test(line)) st.debug = true;
    }
    if (code && !test) {
      if (/(console\.(?:log|info|debug|warn)|\blogger\.\w+|\blog\.\w+|\blogging\.\w+|\bprint\(|fmt\.Print\w*|System\.out\.print\w*|\bLog\.[divw]\(|\bLog::\w+|\bputs\b|error_log)\s*\(?.*(?:\bbvn\b|\bnin\b|\bcvv\b|password|passwd|card_?(?:number|no)\b|account_?number|\botp\b|(?:^|[^A-Za-z])pin(?![a-z]))/i.test(line)) st.logsPii = true;
      if (sqlConcat(line, ext)) st.sqlConcat++;
    }
  }
}
const lastName = (s) => String(s).replace(/[\[\]'"]/g, ".").split(".").filter(Boolean).pop() || s;

/** True when the line builds SQL text by joining strings or interpolating values. */
function sqlConcat(line, ext) {
  if (!/\b(select\s+[^;]*?\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b/i.test(line)) return false;
  if (/\bsql`|Prisma\.sql|sql\.raw|\$queryRaw`|\.raw`/.test(line)) return false;
  if (/\$\{|#\{/.test(line)) return true;
  if (/["'`]\s*(?:\+|\.)\s*[\w$(]/.test(line) || /[\w)\]]\s*(?:\+|\.)\s*["'`]/.test(line)) return true;
  if (/\bf["']|\bF["']/.test(line) && /\{[\w.\[\]()'"]+\}/.test(line)) return true;
  if (/["']\s*%\s*[\w(]/.test(line) && /%[sd]/.test(line)) return true;
  if (/\.format\(|Sprintf\(|String\.format\(/.test(line) && /%s|%v|%d|\{\}|\{\d?\}/.test(line)) return true;
  if (ext === "php" && /"[^"]*\b(select|insert|update|delete)\b[^"]*\$\w+/i.test(line)) return true;
  return false;
}

/** Examine a cookie-setting call and the lines after it for Secure, HttpOnly and SameSite. */
function cookieLine(st, lines, i, line) {
  const setting = /\bres\.cookie\(|\bcookies?\.set\(|\.setCookie\(|\bset_cookie\(|\bsetcookie\(|session_set_cookie_params\(|new\s+(?:javax\.servlet\.http\.)?Cookie\(|http\.Cookie\{|\bcookie\s*:\s*\{|\bcookies\[[^\]]+\]\s*=|\bresponse\.cookies|Set-Cookie/i;
  const django = /^\s*(SESSION)_COOKIE_(SECURE|HTTPONLY|SAMESITE)\s*=\s*(\S+)/.exec(line);
  if (django) {
    const key = django[1], flag = django[2], v = django[3].replace(/['",]/g, "");
    let site = st.cookieSites.find((s) => s.settings === key);
    if (!site) { site = { settings: key, secure: false, httponly: true, samesite: "lax" }; st.cookieSites.push(site); }
    if (flag === "SECURE") site.secure = /^true$/i.test(v);
    if (flag === "HTTPONLY") site.httponly = /^true$/i.test(v);
    if (flag === "SAMESITE") site.samesite = /^(lax|strict|none)$/i.test(v) ? v.toLowerCase() : "unset";
    return;
  }
  if (!setting.test(line)) return;
  let end = i + 1;
  while (end < lines.length && end < i + 9 && !setting.test(lines[end])) end++;
  const win = lines.slice(i, end).join("\n");
  const flag = (yes, no) => (no.test(win) ? false : yes.test(win));
  const secure = flag(/\bsecure\s*[:=]\s*(?:true|1)\b|\bSecure\b(?!\s*[:=]\s*false)(?=[;\s,"'}]|$)|['"]secure['"]\s*=>\s*true|setSecure\(\s*true|Secure:\s*true|SESSION_COOKIE_SECURE|session_set_cookie_params\([^)]*true/i,
    /\bsecure\s*[:=]\s*(?:false|0|nil)\b|['"]secure['"]\s*=>\s*false|setSecure\(\s*false|Secure:\s*false/i);
  const httponly = flag(/\bhttp_?only\s*[:=]\s*(?:true|1)\b|\bHttpOnly\b(?!\s*[:=]\s*false)|['"]httponly['"]\s*=>\s*true|setHttpOnly\(\s*true|HttpOnly:\s*true/i,
    /\bhttp_?only\s*[:=]\s*(?:false|0|nil)\b|['"]httponly['"]\s*=>\s*false|setHttpOnly\(\s*false|HttpOnly:\s*false/i);
  const ss = /same_?site['"]?\s*(?:[:=]|=>)\s*(?::|['"]?(?:http\.|SameSite)?)?(lax|strict|none)/i.exec(win) || /SameSite=(lax|strict|none)/i.exec(win) || /SameSite(Lax|Strict|None)Mode/.exec(win);
  st.cookieSites.push({ secure, httponly, samesite: ss ? ss[1].toLowerCase() : "unset" });
}

// ------------------------------------------------------------------------------------------------ audit of dependencies
function npmAudit(root) {
  if (!fs.existsSync(path.join(root, "package-lock.json"))) return null;
  let out;
  try {
    out = execFileSync("npm", ["audit", "--package-lock-only", "--json", "--no-fund"], { cwd: root, timeout: 30000, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], maxBuffer: 16 * 1024 * 1024 });
  } catch (e) { out = e && e.stdout; }
  try {
    const v = JSON.parse(out).metadata.vulnerabilities;
    if (v && Number.isFinite(v.critical) && Number.isFinite(v.high)) return { critical: v.critical, high: v.high };
  } catch (_) { /* offline or no npm: skipped */ }
  return null;
}

// ------------------------------------------------------------------------------------------------ public
function analyse(dir, opts = {}) {
  const root = path.resolve(dir || ".");
  let stat;
  try { stat = fs.statSync(root); } catch (_) { throw new Error("cannot read " + root); }
  if (!stat.isDirectory()) throw new Error(root + " is not a directory");
  const st = newState();
  const files = walk(root);
  let name = path.basename(root);
  for (const f of files) {
    if (!isTextFile(f)) continue;
    let size; try { size = fs.statSync(f).size; } catch (_) { continue; }
    if (size > MAX_BYTES) continue;
    let text; try { text = fs.readFileSync(f, "utf8"); } catch (_) { continue; }
    if (text.includes("\u0000")) continue;
    const rel = path.relative(root, f).split(path.sep).join("/");
    st.files++;
    if (rel === "package.json") { try { const j = JSON.parse(text); if (j && typeof j.name === "string") name = j.name.slice(0, 100); } catch (_) { /* ignore */ } }
    scanFile(st, rel, text);
  }
  const audit = opts.audit ? npmAudit(root) : null;
  return { root, st, name, audit };
}

function buildManifest(a, declared) {
  const { st } = a;
  const sites = st.cookieSites;
  const order = ["none", "unset", "lax", "strict"];
  const cookies = sites.length
    ? { secure: sites.every((s) => s.secure), httponly: sites.every((s) => s.httponly), samesite: sites.map((s) => s.samesite).sort((x, y) => order.indexOf(x) - order.indexOf(y))[0] }
    : { secure: null, httponly: null, samesite: null };
  const tls = st.tlsVersions.length ? "1." + Math.min(...st.tlsVersions) : null;
  const seen = new Set();
  const floats = st.floats.filter((f) => { const k = f.file + ":" + f.line + ":" + f.field; if (seen.has(k)) return false; seen.add(k); return true; })
    .slice(0, 500).map((f) => ({ file: f.file, line: f.line, field: f.field, type: f.type }));
  return {
    schema: "lof.manifest/1",
    project: { name: a.name, languages: [...st.languages].sort(), frameworks: [...st.frameworks].sort() },
    findings: {
      money_float_fields: floats,
      password_hashing: [...st.password].sort(),
      pin_hashing: [...st.pin].sort(),
      weak_hashes: [...st.weak].sort(),
      secrets_in_repo: st.secrets,
      cookies,
      cors_wildcard: st.cors,
      rate_limiting: st.rate,
      idempotency_keys: st.idem,
      double_entry_ledger: st.debit && st.credit,
      mfa: st.mfa,
      webhook_signature_verify: st.webhookSig,
      audit_log: st.audit,
      field_encryption: st.fieldEnc,
      tls_min: tls,
      hsts: st.hsts,
      csp: st.csp,
      logs_pii: st.logsPii,
      dependency_vulns: a.audit,
      sql_string_concat: st.sqlConcat,
      debug_enabled: st.debug,
    },
    declared: declared || {},
  };
}

const DECLARED_KEYS = ["dpo_appointed", "dpia_done", "breach_72h_process", "ngcert_reporting", "kyc_tiers_enforced", "bvn_nin_on_wallets", "fraud_desk",
  "daily_reconciliation", "maker_checker", "pci_scope_defined", "nibss_watchlist_checked", "pnd_lien_controls", "customer_funds_segregated", "incident_runbook"];
/** Read a --declare file: a JSON object of the known boolean keys. Unknown keys are rejected so typos are not silent. */
function readDeclared(file) {
  let j;
  try { j = JSON.parse(fs.readFileSync(file, "utf8")); } catch (e) { throw new Error(`cannot read declared answers from ${file}: ${e.code || "invalid JSON"}`); }
  if (!j || typeof j !== "object" || Array.isArray(j)) throw new Error("declared file must be a JSON object");
  if (j.declared && typeof j.declared === "object") j = j.declared;
  const out = {};
  for (const [k, v] of Object.entries(j)) {
    if (!DECLARED_KEYS.includes(k)) throw new Error(`unknown declared key "${k}" (known: ${DECLARED_KEYS.join(", ")})`);
    if (typeof v !== "boolean") throw new Error(`declared.${k} must be true or false`);
    out[k] = v;
  }
  return out;
}

/** @returns {object} the lof.manifest/1 manifest for `dir`. `opts.audit` runs npm audit on package-lock.json; `opts.declared` is an object. */
function scan(dir, opts = {}) { return buildManifest(analyse(dir, opts), opts.declared); }

// ------------------------------------------------------------------------------------------------ kobo plan
const ident = (s) => { if (!/^[A-Za-z_][\w.]*$/.test(s)) throw new Error("unsafe identifier " + JSON.stringify(s)); return s; };
const quote = (dialect, s) => ident(s).split(".").map((p) => (dialect === "mysql" ? "`" + p + "`" : '"' + p + '"')).join(".");

/** The expand / backfill / verify / contract plan for each float money column found. */
function koboPlan(dir, opts = {}) {
  const dialect = opts.dialect || "postgres";
  if (dialect !== "postgres" && dialect !== "mysql") throw new Error("dialect must be postgres or mysql");
  const a = analyse(dir, { audit: false });
  const seen = new Set(), columns = [], codeSites = [];
  for (const f of a.st.floats) {
    const k = f.file + ":" + f.line + ":" + f.field;
    if (seen.has(k)) continue; seen.add(k);
    if (f.table && f.source !== "code" && f.source !== "java" && f.source !== "go") {
      const t = f.source === "django" ? `<app>_${f.table.toLowerCase()}` : f.table;
      const ph = t.includes("<");
      const col = f.field, kc = col + "_kobo";
      const T = ph ? t : quote(dialect, t), C = quote(dialect, col), K = quote(dialect, kc);
      const num = dialect === "postgres" ? `${C}::numeric` : `CAST(${C} AS DECIMAL(24,6))`;
      const sum = `SUM(ROUND(${num} * 100))`;
      columns.push({
        table: t, column: col, kobo_column: kc, type: f.type, file: f.file, line: f.line, source: f.source, table_is_placeholder: ph,
        steps: {
          expand: [`ALTER TABLE ${T} ADD COLUMN ${K} BIGINT${dialect === "mysql" ? " NULL" : ""};`],
          backfill: [
            `-- run in batches on a large table; the application writes both columns from the expand deploy onward`,
            dialect === "postgres"
              ? `UPDATE ${T} SET ${K} = ROUND(${num} * 100) WHERE ${K} IS NULL AND ${C} IS NOT NULL;`
              : `UPDATE ${T} SET ${K} = ROUND(${num} * 100) WHERE ${K} IS NULL AND ${C} IS NOT NULL LIMIT 10000;  -- repeat until 0 rows`,
          ],
          verify: [
            `-- both queries must pass before reads are switched: sums are equal and no row differs`,
            dialect === "postgres"
              ? `SELECT ${sum}::bigint AS expected_kobo, SUM(${K}) AS actual_kobo FROM ${T} WHERE ${C} IS NOT NULL;`
              : `SELECT CAST(${sum} AS SIGNED) AS expected_kobo, SUM(${K}) AS actual_kobo FROM ${T} WHERE ${C} IS NOT NULL;`,
            dialect === "postgres"
              ? `SELECT COUNT(*) AS mismatched FROM ${T} WHERE ${C} IS NOT NULL AND ${K} IS DISTINCT FROM ROUND(${num} * 100);   -- must be 0`
              : `SELECT COUNT(*) AS mismatched FROM ${T} WHERE ${C} IS NOT NULL AND NOT (${K} <=> ROUND(${num} * 100));   -- must be 0`,
          ],
          switch: [`-- application release: read and write ${kc} only (integer kobo, lof.money), stop writing ${col}; keep ${col} for one release to allow rollback`],
          contract: [
            `-- later release, after the rollback window and a final verify`,
            `ALTER TABLE ${T} ${dialect === "postgres" ? "ALTER COLUMN " + K + " SET NOT NULL" : "MODIFY " + K + " BIGINT NOT NULL"};   -- only if ${col} was NOT NULL`,
            `ALTER TABLE ${T} DROP COLUMN ${C};`,
          ],
        },
      });
    } else codeSites.push({ file: f.file, line: f.line, field: f.field, type: f.type });
  }
  return { dialect, columns, code_sites: codeSites };
}

function renderKoboPlan(plan) {
  const out = [`-- LOF kobo migration plan (${plan.dialect}): expand, backfill, verify, switch, contract`, `-- Review every statement. Run per column, in order, one release step at a time.`];
  if (!plan.columns.length) out.push("", "-- No float money columns were found in SQL, Prisma, Django, SQLAlchemy, Laravel or Rails files.");
  for (const c of plan.columns) {
    out.push("", `-- ===== ${c.table}.${c.column} (${c.type}, ${c.file}:${c.line}) -> ${c.kobo_column} BIGINT =====`);
    if (c.table_is_placeholder) out.push(`-- replace ${c.table} with the real table name (Django: <app label>_<model>)`);
    for (const [step, lines] of Object.entries(c.steps)) { out.push(`-- ${step}`); out.push(...lines); }
  }
  if (plan.code_sites.length) {
    out.push("", "-- Code that handles money as a float (fix by hand: parse text with lof.money.parse, hold integer kobo, format with lof.money.format):");
    for (const s of plan.code_sites) out.push(`--   ${s.file}:${s.line}  ${s.field} (${s.type})`);
  }
  return out.join("\n");
}

module.exports = { scan, analyse, buildManifest, readDeclared, koboPlan, renderKoboPlan, DECLARED_KEYS, sqlConcat };
