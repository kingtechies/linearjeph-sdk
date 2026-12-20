"""LOF codebase scanner. Reads files locally and builds a ``lof.manifest/1``: counts, booleans, relative file paths, line
numbers and field names. Never source text, never env values, never a matched secret (secrets are only counted).

Heuristics are line based and language aware (Python, Django, SQLAlchemy, JS/TS, Prisma, Go, PHP, Ruby, Java/Kotlin, SQL,
C#, Dart). They find evidence, they do not prove its absence: a missing signal is simply not reported (a key is omitted
rather than guessed). Limits: skips node_modules/.git/vendor/venv/dist/build and test folders, files over 1 MB, symlinks,
and stops after 20,000 files. Standard library only.
"""
import json
import os
import re

__all__ = ["scan", "build_manifest", "float_fields", "render_kobo_plan", "kobo_plan", "SCHEMA", "DIALECTS"]

SCHEMA = "lof.manifest/1"
DIALECTS = ("postgres", "mysql")
MAX_FILES = 20000
MAX_BYTES = 1024 * 1024
MAX_FLOAT_FIELDS = 500
SKIP_DIRS = {"node_modules", ".git", "vendor", "venv", ".venv", "env", "dist", "build", "__pycache__", ".next", ".nuxt",
             ".svelte-kit", "target", "coverage", ".tox", ".cache", "site-packages", ".idea", ".vscode", ".gradle", "Pods",
             "bower_components", ".terraform", ".mypy_cache", ".pytest_cache", ".turbo", "out", ".dart_tool"}
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "e2e", "fixtures", "testdata", "__mocks__", "mocks", "cypress"}
KEEP_DOT_DIRS = {".github", ".circleci"}
LANG_EXT = {"py": "python", "js": "javascript", "jsx": "javascript", "mjs": "javascript", "cjs": "javascript",
            "ts": "typescript", "tsx": "typescript", "go": "go", "php": "php", "rb": "ruby", "java": "java", "kt": "kotlin",
            "sql": "sql", "rs": "rust", "dart": "dart", "cs": "csharp", "scala": "scala", "prisma": "prisma"}
CONFIG_EXT = {"json", "yml", "yaml", "toml", "ini", "cfg", "conf", "xml", "properties", "env", "tf", "gradle", "kts", "txt"}
CONFIG_NAMES = {"Dockerfile", "Gemfile", "Procfile", "go.mod", ".env", "nginx.conf"}
SECRET_RES = [re.compile(p) for p in (
    r"\bAKIA[0-9A-Z]{16}\b", r"\bsk_live_[0-9A-Za-z]{16,}", r"\bghp_[A-Za-z0-9]{30,}", r"\bgithub_pat_[A-Za-z0-9_]{40,}",
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----", r"\bxox[baprs]-[A-Za-z0-9-]{10,}",
    r"\bAIza[0-9A-Za-z_-]{35}", r"\bljk_[A-Za-z0-9_-]{24,}", r"\bljp_sk_[A-Za-z0-9_-]{20,}")]
_PLACEHOLDER = re.compile(r"(?i)example|placeholder|your[_-]|xxxx|changeme|<[a-z_ -]+>|dummy|fake")

# ------------------------------------------------------------------ money field detection
MONEY_WORDS = {"amount", "amt", "balance", "price", "fee", "fees", "total", "charge", "charges", "payout", "salary", "wage",
               "wages", "cost", "kobo", "naira", "ngn", "payment", "debit", "credit", "wallet", "withdrawal", "deposit",
               "refund", "fare", "commission", "cashback", "revenue", "principal", "interest", "tax", "vat", "funds",
               "stake", "fine", "penalty", "tip", "bonus", "premium", "invoice", "settlement"}
_WORDS = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")


def is_money_name(name):
    return any(w.lower() in MONEY_WORDS for w in _WORDS.findall(name))


def _snake(name):
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name)
    return s.lower()


_FLOAT_SQL = r"(float\d*|real|double(?:\s+precision)?)"
RE_PY_DJANGO = re.compile(r"^\s*(\w+)\s*=\s*(?:models\.)?(FloatField)\(")
RE_PY_SA = re.compile(r"^\s*(\w+)\s*(?::[^=]+)?=\s*(?:\w+\.)?(?:Column|mapped_column)\(.*?\b(?:\w+\.)?(Float|FLOAT|REAL|DOUBLE_PRECISION)\b")
RE_PY_MAPPED = re.compile(r"^\s*(\w+)\s*:\s*Mapped\[\s*(?:Optional\[\s*)?(float)\b")
RE_PY_ANN = re.compile(r"(?<![\w.'\"])(\w+)\s*:\s*(?:Optional\[\s*)?(float)\b")
RE_PY_ASSIGN = re.compile(r"^\s*(?:self\.)?(\w+)\s*=\s*(float)\(")
RE_PY_LIT = re.compile(r"^\s*(\w+)\s*=\s*-?\d+\.\d+\s*(?:#.*)?$")
RE_PY_TABLENAME = re.compile(r"^\s*__tablename__\s*=\s*['\"](\w+)['\"]")
RE_PY_CLASS = re.compile(r"^class\s+(\w+)")
RE_JS_PARSEFLOAT = re.compile(r"\b(\w+)\s*[:=]\s*(?:Number\.)?(parseFloat)\(")
RE_JS_SEQ = re.compile(r"\b(\w+)\s*:\s*(?:\{\s*type:\s*)?(?:DataTypes|Sequelize)\.(FLOAT|DOUBLE|REAL)\b")
RE_JS_TYPEORM = re.compile(r"""@Column\(\s*(?:\{\s*type:\s*)?['"](float|double|real|float4|float8|double precision)['"]""", re.I)
RE_JS_FIELD = re.compile(r"^\s*(?:public\s+|private\s+|readonly\s+)*(\w+)[!?]?\s*[:=]")
RE_JS_MONGOOSE = re.compile(r"(?:^|[{,])\s*(\w+)\s*:\s*(?:\{\s*type:\s*)?(Number)\b")
RE_PRISMA_MODEL = re.compile(r"^model\s+(\w+)\s*\{")
RE_PRISMA_FIELD = re.compile(r"^\s*(\w+)\s+(Float)\??\b")
RE_GO_STRUCT = re.compile(r"^type\s+(\w+)\s+struct\b")
RE_GO_FIELD = re.compile(r"^\s*(\w+)\s+\*?(float32|float64)\b")
RE_PHP_BLUEPRINT = re.compile(r"""\$table->(float|double|real)\(\s*['"](\w+)['"]""")
RE_PHP_CAST = re.compile(r"\$(\w+)\s*=\s*(?:\((float)\)|(floatval)\()")
RE_PHP_PROP = re.compile(r"(?:public|private|protected)\s+\??(float)\s+\$(\w+)")
RE_PHP_SCHEMA = re.compile(r"""Schema::(?:create|table)\(\s*['"](\w+)['"]""")
RE_RB_TFLOAT = re.compile(r"\bt\.(float)\s+:(\w+)")
RE_RB_ADD = re.compile(r"""add_column\s+[:'"](\w+)['"]?\s*,\s*[:'"](\w+)['"]?\s*,\s*:(float)""")
RE_RB_TABLE = re.compile(r"""create_table\s+[:'"](\w+)""")
RE_RB_TOF = re.compile(r"\b(\w+)\s*=\s*[\w.@]+\.(to_f)\b")
RE_JAVA_CLASS = re.compile(r"\b(?:class|record|data class)\s+(\w+)")
RE_JAVA_FIELD = re.compile(r"\b(double|float|Double|Float)\s+(\w+)\s*[;=,)]")
RE_KT_FIELD = re.compile(r"\b(?:val|var)\s+(\w+)\s*:\s*(Double|Float)\??")
RE_SQL_TABLE = re.compile(r"""(?i)\bcreate\s+(?:temp(?:orary)?\s+)?table\s+(?:if\s+not\s+exists\s+)?[`"\[]?(?:\w+[`"\]]?\.[`"\[]?)?(\w+)""")
RE_SQL_ALTER = re.compile(r"""(?i)\balter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?[`"\[]?(?:\w+[`"\]]?\.[`"\[]?)?(\w+)""")
RE_SQL_COL = re.compile(r"""(?i)^\s*(?:add\s+(?:column\s+)?)?[`"\[]?(\w+)[`"\]]?\s+""" + _FLOAT_SQL + r"\b")
RE_SQL_ADD = re.compile(r"""(?i)\badd\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?[`"\[]?(\w+)[`"\]]?\s+""" + _FLOAT_SQL + r"\b")


class _Fields(object):
    """Collects float money fields for one file, tracking the enclosing table or model."""

    def __init__(self, rel, ext, text):
        self.rel, self.ext = rel, ext
        self.out = []
        self.table = None
        self.pending_float = None  # TypeORM: @Column('float') applies to the next field line
        self.mongoose = "mongoose" in text

    def add(self, line_no, field, typ, table=None):
        if is_money_name(field):
            self.out.append({"file": self.rel, "line": line_no, "field": field, "type": typ, "table": table or self.table})

    def line(self, n, ln):
        e = self.ext
        if e == "py":
            m = RE_PY_CLASS.match(ln)
            if m:
                self.table = _snake(m.group(1))
            m = RE_PY_TABLENAME.match(ln)
            if m:
                self.table = m.group(1)
            for rx in (RE_PY_DJANGO, RE_PY_SA, RE_PY_MAPPED, RE_PY_ASSIGN, RE_PY_LIT):
                m = rx.match(ln)
                if m:
                    self.add(n, m.group(1), m.group(2) if rx is not RE_PY_LIT else "float literal")
                    break
            else:
                for m in RE_PY_ANN.finditer(ln):
                    self.add(n, m.group(1), "float")
        elif e in ("js", "jsx", "mjs", "cjs", "ts", "tsx"):
            m = RE_JS_PARSEFLOAT.search(ln)
            if m:
                self.add(n, m.group(1), "parseFloat")
            m = RE_JS_SEQ.search(ln)
            if m:
                self.add(n, m.group(1), m.group(2))
            if self.pending_float:
                m = RE_JS_FIELD.match(ln)
                if m:
                    self.add(n, m.group(1), self.pending_float)
                    self.pending_float = None
            m = RE_JS_TYPEORM.search(ln)
            if m:
                self.pending_float = m.group(1)
                tail = RE_JS_FIELD.match(ln[m.end():].split(")", 1)[-1])
                if tail:
                    self.add(n, tail.group(1), m.group(1))
                    self.pending_float = None
            if self.mongoose:
                for m in RE_JS_MONGOOSE.finditer(ln):
                    self.add(n, m.group(1), "Number")
        elif e == "prisma":
            m = RE_PRISMA_MODEL.match(ln)
            if m:
                self.table = m.group(1)
            m = RE_PRISMA_FIELD.match(ln)
            if m:
                self.add(n, m.group(1), "Float")
        elif e == "go":
            m = RE_GO_STRUCT.match(ln)
            if m:
                self.table = _snake(m.group(1))
            m = RE_GO_FIELD.match(ln)
            if m:
                self.add(n, m.group(1), m.group(2))
        elif e == "php":
            m = RE_PHP_SCHEMA.search(ln)
            if m:
                self.table = m.group(1)
            m = RE_PHP_BLUEPRINT.search(ln)
            if m:
                self.add(n, m.group(2), m.group(1))
            m = RE_PHP_CAST.search(ln)
            if m:
                self.add(n, m.group(1), "float")
            m = RE_PHP_PROP.search(ln)
            if m:
                self.add(n, m.group(2), "float")
        elif e == "rb":
            m = RE_RB_TABLE.search(ln)
            if m:
                self.table = m.group(1)
            m = RE_RB_TFLOAT.search(ln)
            if m:
                self.add(n, m.group(2), "float")
            m = RE_RB_ADD.search(ln)
            if m:
                self.add(n, m.group(2), "float", m.group(1))
            m = RE_RB_TOF.search(ln)
            if m:
                self.add(n, m.group(1), "to_f")
        elif e in ("java", "kt", "cs", "dart", "scala"):
            m = RE_JAVA_CLASS.search(ln)
            if m:
                self.table = _snake(m.group(1))
            m = RE_KT_FIELD.search(ln) if e == "kt" else None
            if m:
                self.add(n, m.group(1), m.group(2))
            else:
                m = RE_JAVA_FIELD.search(ln)
                if m:
                    self.add(n, m.group(2), m.group(1))
        elif e == "sql":
            m = RE_SQL_TABLE.search(ln)
            if m:
                self.table = m.group(1)
            else:
                m = RE_SQL_ALTER.search(ln)
                if m:
                    self.table = m.group(1)
            m = RE_SQL_ADD.search(ln) or RE_SQL_COL.match(ln)
            if m:
                self.add(n, m.group(1), m.group(2).upper())


# ------------------------------------------------------------------ other signals
_HASH_ALGOS = (("argon2id", re.compile(r"argon2id", re.I)), ("argon2", re.compile(r"argon2(?!id)", re.I)),
               ("bcrypt", re.compile(r"bcrypt", re.I)), ("scrypt", re.compile(r"\bscrypt\b", re.I)),
               ("pbkdf2", re.compile(r"pbkdf2", re.I)))
_PIN_LINE = re.compile(r"(?i)\bpin\b|pin_?hash|hash_?pin|_pin\b|\bpin_|\bpin[A-Z]|[a-z]Pin\b|\bPin[A-Z_]")
_WEAK = (("md5", re.compile(r"(?i)\bmd5\b|hashlib\.md5|createHash\(\s*['\"]md5|MessageDigest\.getInstance\(\s*\"MD5|crypto/md5|Digest::MD5")),
         ("sha1", re.compile(r"(?i)hashlib\.sha1|createHash\(\s*['\"]sha1|MessageDigest\.getInstance\(\s*\"SHA-?1|crypto/sha1|Digest::SHA1|\bsha1\(")))
_WEAK_OK = re.compile(r"(?i)usedforsecurity\s*=\s*False|etag|checksum|cache|fingerprint|gravatar|git\b")
_RATE = re.compile(r"(?i)express-rate-limit|rate-limiter-flexible|ratelimit|rate_limit|ratelimiter|throttl|slowapi|flask[_-]limiter|"
                   r"\bLimiter\(|rack-attack|Rack::Attack|ulule/limiter|golang\.org/x/time/rate|bucket4j|limit_req|@nestjs/throttler")
_IDEM = re.compile(r"(?i)idempoten(?:cy|t)[-_ ]?key")
_MFA = re.compile(r"(?i)pyotp|\btotp\b|otplib|speakeasy|django[_-]otp|two_factor|\b2fa\b|\bmfa\b|webauthn|fido2|authenticator[_ -]app|google2fa")
_AUDIT = re.compile(r"(?i)audit[_-]?log|auditlog|audit[_-]?trail|simple[_-]?history|paper_trail|auditable|AuditEvent")
_ENCRYPT = re.compile(r"(?i)\bFernet\b|\bAESGCM\b|aes-256-gcm|aes-256-cbc|createCipheriv|EncryptedCharField|EncryptedTextField|"
                      r"EncryptedField|django[_-]fernet|cipher\.NewGCM|attr_encrypted|lockbox|Crypt::encrypt|crypto\.seal|lof\.crypto|seal\(")
_WEBHOOK_VERIFY = re.compile(r"(?i)constructEvent|verify_webhook|verifyWebhook|webhook\.verify|Stripe-Signature|X-Paystack-Signature|"
                             r"x-flutterwave-signature|verif[yi]\w*signature")
_HMAC_CMP = re.compile(r"(?i)compare_digest|timingSafeEqual|hmac\.Equal|hash_equals|secure_compare|MessageDigest\.isEqual")
_HSTS = re.compile(r"(?i)Strict-Transport-Security|SECURE_HSTS_SECONDS\s*=\s*[1-9]|\bhsts\b|\bhelmet\(")
_CSP = re.compile(r"(?i)Content-Security-Policy|CSP_DEFAULT_SRC|django[_-]csp|contentSecurityPolicy|CONTENT_SECURITY_POLICY")
_CORS = re.compile(r"(?i)CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|Access-Control-Allow-Origin['\"]?\s*[:,=]\s*['\"]?\*|"
                   r"origin\s*:\s*['\"]\*['\"]|allow_origins\s*=\s*\[\s*['\"]\*|AllowAllOrigins\s*:\s*true|AllowedOrigins\s*:\s*\[\]string\{\s*\"\*\"|"
                   r"setAllowedOrigins\(.*\"\*\"|\bapp\.use\(\s*cors\(\s*\)\s*\)")
_DEBUG = re.compile(r"^\s*DEBUG\s*=\s*True\b|\bapp\.run\([^)]*debug\s*=\s*True|^\s*APP_DEBUG\s*=\s*true|['\"]debug['\"]\s*=>\s*true|FLASK_DEBUG\s*=\s*1", re.I)
_LOG_PII = re.compile(r"(?i)\b(?:log|logger|logging|console|print|println|puts|fmt\.Print\w*|Log\.\w+)\b[^\n]*"
                      r"\b(?:bvn|nin|password|passwd|pin|card_?number|cvv|cvc|pan|otp)\b")
_SQL_VERB = re.compile(r"(?i)['\"`]\s*(?:select\b[^'\"`]*\bfrom\b|insert\s+into\b|update\s+\w+\s+set\b|delete\s+from\b)")
_SQL_INTERP = re.compile(r"""(?ix)
    \bf['\"][^'\"]*\{                     # python f-string
  | \$\{                                 # js template literal
  | \#\{                                 # ruby
  | ['\"`]\s*\+\s*\w | \w\s*\+\s*['\"`]  # concatenation
  | \.format\( | ['\"]\s*%\s*[\(\w]      # python format / percent
  | Sprintf\( | String\.format\(         # go / java
  | ["][^"]*\$\w+[^"]*["]                # php interpolation
""")
_TLS_LINE = re.compile(r"(?i)ssl_protocols|min_?version|ssl_min|tls_min|SSLProtocol|minimum_protocol|ssl_version|tlsMinVersion")
_TLS_TOK = re.compile(r"(?i)VersionTLS1([0-3])\b|TLSv?1[._]([0-3])\b|TLSv?1\b|TLS_?1[._]([0-3])\b")
_COOKIE_CTX = re.compile(r"(?i)cookie|session")
_COOKIE_KEYS = {
    "secure": re.compile(r"(?i)\b(?:session_cookie_|csrf_cookie_|cookie_)?secure['\"]?\s*(?:=>|[:=])\s*['\"]?(true|false|1|0|on|off)\b"),
    "httponly": re.compile(r"(?i)\b(?:session_cookie_|csrf_cookie_|cookie_)?http_?only['\"]?\s*(?:=>|[:=])\s*['\"]?(true|false|1|0|on|off)\b"),
    "samesite": re.compile(r"(?i)\b(?:session_cookie_|csrf_cookie_|cookie_)?same_?site['\"]?\s*(?:=>|[:=])\s*['\"]?(?:http\.SameSite|SameSite\.)?(lax|strict|none|false)(?:mode)?\b"),
}
_DECLARED_KEYS = ("dpo_appointed", "dpia_done", "breach_72h_process", "ngcert_reporting", "kyc_tiers_enforced",
                  "bvn_nin_on_wallets", "fraud_desk", "daily_reconciliation", "maker_checker", "pci_scope_defined",
                  "nibss_watchlist_checked", "pnd_lien_controls", "customer_funds_segregated", "incident_runbook")
_FRAMEWORKS = (("django", "django"), ("flask", "flask"), ("fastapi", "fastapi"), ("sqlalchemy", "sqlalchemy"),
               ("djangorestframework", "drf"), ("celery", "celery"), ("express", "express"), ("@nestjs/core", "nestjs"),
               ("next", "next"), ("react", "react"), ("fastify", "fastify"), ("mongoose", "mongoose"),
               ("sequelize", "sequelize"), ("typeorm", "typeorm"), ("prisma", "prisma"), ("@prisma/client", "prisma"),
               ("laravel/framework", "laravel"), ("symfony", "symfony"), ("rails", "rails"), ("sinatra", "sinatra"),
               ("gin-gonic/gin", "gin"), ("go-chi/chi", "chi"), ("gorm.io/gorm", "gorm"), ("labstack/echo", "echo"),
               ("spring-boot", "spring-boot"), ("flutter", "flutter"), ("hibernate", "hibernate"))
_MANIFESTS = {"requirements.txt", "pyproject.toml", "pipfile", "setup.py", "setup.cfg", "package.json", "go.mod",
              "composer.json", "gemfile", "pom.xml", "build.gradle", "build.gradle.kts", "pubspec.yaml"}


class _Acc(object):
    def __init__(self):
        self.files = 0
        self.languages = set()
        self.fields = []
        self.pw, self.pin, self.weak = set(), set(), set()
        self.secrets = 0
        self.cookies = {}
        self.cors = self.rate = self.idem = self.mfa = self.audit = self.enc = self.hsts = self.csp = False
        self.webhook = self.logs_pii = self.debug = False
        self.ledger_names = self.debit = self.credit = self.double_entry = False
        self.sql_concat = 0
        self.tls = None
        self.manifest_text = []
        self.name = None
        self.declared = {}


_SAMESITE_RANK = {"none": 0, "false": 0, "lax": 1, "strict": 2}


def _cookie(acc, key, v):
    """Keep the weakest setting seen anywhere: one insecure cookie makes the project insecure."""
    if key == "samesite":
        cur = acc.cookies.get(key)
        if cur is None or _SAMESITE_RANK.get(v, 0) < _SAMESITE_RANK.get(cur, 0):
            acc.cookies[key] = v
    else:
        acc.cookies[key] = acc.cookies.get(key, True) and v in ("true", "1", "on")


def _tls_floor(acc, ln):
    if not _TLS_LINE.search(ln):
        return
    for m in _TLS_TOK.finditer(ln):
        minor = m.group(1) or m.group(2) or m.group(3) or "0"
        ver = "1." + minor
        if acc.tls is None or ver < acc.tls:
            acc.tls = ver


def _scan_text(acc, rel, name, ext, text, in_tests):
    low_name = name.lower()
    if low_name in _MANIFESTS:
        acc.manifest_text.append(text.lower())
        if low_name == "package.json" and acc.name is None:
            try:
                n = json.loads(text).get("name")
                acc.name = n if isinstance(n, str) else None
            except ValueError:
                pass
        if low_name == "pyproject.toml" and acc.name is None:
            m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', text)
            acc.name = m.group(1) if m else None
    if name in ("lof.declared.json", ".lof.json") and not in_tests:
        try:
            data = json.loads(text)
            for k in _DECLARED_KEYS:
                if isinstance(data.get(k), bool):
                    acc.declared[k] = data[k]
        except (ValueError, AttributeError):
            pass
        return
    is_code = ext in LANG_EXT
    if is_code and not in_tests:
        acc.languages.add(LANG_EXT[ext])
    if in_tests:
        return
    fields = _Fields(rel, ext, text) if (is_code and not (ext == "py" and "/migrations/" in "/" + rel)) else None
    lowered = text.lower()
    if "ledger" in lowered and ("entry" in lowered or "entries" in lowered):
        acc.ledger_names = True
    if re.search(r"\bdebit", lowered):
        acc.debit = True
    if re.search(r"\bcredit", lowered):
        acc.credit = True
    if re.search(r"double[-_ ]?entry", lowered):
        acc.double_entry = True
    if "webhook" in lowered and ("hmac" in lowered or _WEBHOOK_VERIFY.search(text)) and _HMAC_CMP.search(text):
        acc.webhook = True
    ctx = 0
    for n, ln in enumerate(text.split("\n"), 1):
        if len(ln) > 2000:
            continue
        s = ln.strip()
        if not s:
            continue
        comment = s.startswith(("#", "//", "/*", "*", "--"))
        if any(rx.search(ln) for rx in SECRET_RES) and not _PLACEHOLDER.search(ln):
            acc.secrets += sum(1 for rx in SECRET_RES if rx.search(ln))
        if comment:
            continue
        if fields is not None:
            fields.line(n, ln)
        if is_code or ext in ("env",) or name.startswith(".env"):
            hit_pin = _PIN_LINE.search(ln) is not None
            for algo, rx in _HASH_ALGOS:
                if rx.search(ln):
                    (acc.pin if hit_pin else acc.pw).add(algo)
            if "hash_pin(" in ln or "hashPin(" in ln:
                acc.pin.add("argon2id")
            for algo, rx in _WEAK:
                if rx.search(ln) and not _WEAK_OK.search(ln):
                    acc.weak.add(algo)
            if _LOG_PII.search(ln):
                acc.logs_pii = True
            if _SQL_VERB.search(ln) and _SQL_INTERP.search(ln):
                acc.sql_concat += 1
        if _DEBUG.search(ln):
            acc.debug = True
        if _CORS.search(ln):
            acc.cors = True
        if _RATE.search(ln):
            acc.rate = True
        if _IDEM.search(ln):
            acc.idem = True
        if _MFA.search(ln):
            acc.mfa = True
        if _AUDIT.search(ln):
            acc.audit = True
        if _ENCRYPT.search(ln):
            acc.enc = True
        if _HSTS.search(ln):
            acc.hsts = True
        if _CSP.search(ln):
            acc.csp = True
        _tls_floor(acc, ln)
        if _COOKIE_CTX.search(ln):
            ctx = 8
        if ctx > 0:
            ctx -= 1
            for key, rx in _COOKIE_KEYS.items():
                m = rx.search(ln)
                if m:
                    v = m.group(1).lower()
                    _cookie(acc, key, v)
    if fields is not None:
        acc.fields.extend(fields.out)


def _walk(root):
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        parts = [] if rel_dir == "." else rel_dir.split(os.sep)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and (not d.startswith(".") or d in KEEP_DOT_DIRS))
        in_tests = any(p.lower() in TEST_DIRS for p in parts)
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            if os.path.islink(full):
                continue
            ext = fn.rsplit(".", 1)[-1].lower() if "." in fn else ""
            if not (ext in LANG_EXT or ext in CONFIG_EXT or fn in CONFIG_NAMES or fn.startswith(".env") or fn.lower() in _MANIFESTS
                    or fn in ("lof.declared.json", ".lof.json")):
                continue
            try:
                if os.path.getsize(full) > MAX_BYTES:
                    continue
            except OSError:
                continue
            count += 1
            if count > MAX_FILES:
                return
            test_file = in_tests or bool(re.search(r"(?i)(^test_|_test\.|\.test\.|\.spec\.|_spec\.|^conftest\.|tests?\.py$)", fn))
            yield full, "/".join(parts + [fn]), fn, ext, test_file


def _read(path):
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return None
    if b"\0" in raw[:1024]:
        return None
    return raw.decode("utf-8", "replace")


def _frameworks(acc):
    blob = "\n".join(acc.manifest_text)
    found = set()
    for token, name in _FRAMEWORKS:
        if re.search(r"(?<![\w@/.-])" + re.escape(token) + r"(?![\w-])", blob):
            found.add(name)
    return sorted(found)


def _scan(root):
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise ValueError("not a directory: %s" % root)
    acc = _Acc()
    for full, rel, fn, ext, test_file in _walk(root):
        text = _read(full)
        if text is None:
            continue
        acc.files += 1
        _scan_text(acc, rel, fn, ext, text, test_file)
    return root, acc


def _manifest(root, acc):
    findings = {
        "money_float_fields": [{k: f[k] for k in ("file", "line", "field", "type")} for f in acc.fields[:MAX_FLOAT_FIELDS]],
        "password_hashing": sorted(acc.pw),
        "pin_hashing": sorted(acc.pin),
        "weak_hashes": sorted(acc.weak),
        "secrets_in_repo": acc.secrets,
        "cors_wildcard": acc.cors,
        "rate_limiting": acc.rate,
        "idempotency_keys": acc.idem,
        "double_entry_ledger": acc.double_entry or (acc.ledger_names and acc.debit and acc.credit),
        "mfa": acc.mfa,
        "webhook_signature_verify": acc.webhook,
        "audit_log": acc.audit,
        "field_encryption": acc.enc,
        "hsts": acc.hsts,
        "csp": acc.csp,
        "logs_pii": acc.logs_pii,
        "sql_string_concat": acc.sql_concat,
        "debug_enabled": acc.debug,
    }
    if acc.cookies:
        findings["cookies"] = dict(acc.cookies)
    if acc.tls:
        findings["tls_min"] = acc.tls
    # dependency_vulns is left out on purpose: it needs an advisory database, and a guessed 0 would read as green.
    manifest = {"schema": SCHEMA,
                "project": {"name": (acc.name or os.path.basename(root))[:120], "languages": sorted(acc.languages),
                            "frameworks": _frameworks(acc)},
                "findings": findings}
    if acc.declared:
        manifest["declared"] = dict(acc.declared)
    return manifest


def scan(path="."):
    """Scan a project directory and return the ``lof.manifest/1`` dict. Never includes source text."""
    root, acc = _scan(path)
    return _manifest(root, acc)


build_manifest = scan


def float_fields(path="."):
    """Float money columns with the inferred table, for ``kobo-plan``: ``[{file, line, field, type, table}]``."""
    return _scan(path)[1].fields


# ------------------------------------------------------------------ kobo plan
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _quote(dialect, ident):
    return '"%s"' % ident if dialect == "postgres" else "`%s`" % ident


def render_kobo_plan(fields, dialect="postgres"):
    """An expand / backfill / verify / switch / contract migration plan (SQL with comments) for float money columns."""
    if dialect not in DIALECTS:
        raise ValueError("dialect must be one of: " + ", ".join(DIALECTS))
    seen, items, skipped = set(), [], []
    for f in fields:
        col = _snake(f["field"]) if not _IDENT.match(f["field"]) or f["field"] != f["field"].lower() else f["field"]
        table = f.get("table")
        key = (table, col)
        if key in seen:
            continue
        seen.add(key)
        if not table or not _IDENT.match(table) or not _IDENT.match(col) or col.endswith("_kobo"):
            skipped.append(f)
            continue
        items.append((table, col, f))
    q = lambda s: _quote(dialect, s)  # noqa: E731
    out = ["-- LOF kobo migration plan (%s)" % dialect,
           "-- Move each float money column to integer kobo (BIGINT) with no downtime: expand, backfill, verify, switch, contract.",
           "-- Table names are inferred from the model or struct that holds the field: check each one against your schema first.",
           "-- Run steps 1 and 2 now, 3 until it is clean, deploy step 4 (write both columns, then read kobo), and only run 5 later.",
           ""]
    if not items:
        out.append("-- No float money columns with a known table were found.")
    for table, col, f in items:
        new = col + "_kobo"
        out += ["-- ---- %s.%s  (%s:%s, %s) ----" % (table, col, f["file"], f["line"], f["type"]),
                "-- 1. expand: add the integer column (nullable, no default, cheap)",
                "ALTER TABLE %s ADD COLUMN %s BIGINT;" % (q(table), q(new)), ""]
        if dialect == "postgres":
            exact = "ROUND(%s::numeric * 100)" % q(col)
            out += ["-- 2. backfill (run in batches by primary key on a large table)",
                    "UPDATE %s SET %s = %s::bigint WHERE %s IS NOT NULL AND %s IS NULL;" % (q(table), q(new), exact, q(col), q(new)), "",
                    "-- 3. verify: every row and the total must match exactly (both must return true / 0)",
                    "SELECT COALESCE(SUM(%s), 0) = COALESCE(SUM(%s), 0) AS sums_match FROM %s;" % (q(new), exact, q(table)),
                    "SELECT COUNT(*) AS mismatched_rows FROM %s WHERE %s IS NOT NULL AND %s IS DISTINCT FROM %s::bigint;"
                    % (q(table), q(col), q(new), exact), ""]
        else:
            exact = "ROUND(CAST(%s AS DECIMAL(30,6)) * 100, 0)" % q(col)
            out += ["-- 2. backfill (run in batches by primary key on a large table)",
                    "UPDATE %s SET %s = %s WHERE %s IS NOT NULL AND %s IS NULL;" % (q(table), q(new), exact, q(col), q(new)), "",
                    "-- 3. verify: every row and the total must match exactly (both must return 1 / 0)",
                    "SELECT COALESCE(SUM(%s), 0) = COALESCE(SUM(%s), 0) AS sums_match FROM %s;" % (q(new), exact, q(table)),
                    "SELECT COUNT(*) AS mismatched_rows FROM %s WHERE %s IS NOT NULL AND NOT (%s <=> %s);"
                    % (q(table), q(col), q(new), exact), ""]
        out += ["-- 4. switch: deploy code that writes both columns, then reads %s (use lof.money.parse / format at the edges)." % new,
                "--    Keep both in sync until step 3 stays clean for a full business cycle.", "",
                "-- 5. contract (LATER, after the switch is stable and you have a backup): make it required, then drop the float",
                "-- ALTER TABLE %s ALTER COLUMN %s SET NOT NULL;" % (q(table), q(new)) if dialect == "postgres"
                else "-- ALTER TABLE %s MODIFY %s BIGINT NOT NULL;" % (q(table), q(new)),
                "-- ALTER TABLE %s DROP COLUMN %s;" % (q(table), q(col)), ""]
    for f in skipped:
        name = f["field"] if _IDENT.match(str(f["field"])) else "?"
        out.append("-- skipped %s (%s:%s): table or column name could not be inferred; plan it by hand"
                   % (name, re.sub(r"[^\w./-]", "?", str(f["file"])), f["line"]))
    return "\n".join(out).rstrip() + "\n"


def kobo_plan(path=".", dialect="postgres"):
    """Scan ``path`` and return the kobo migration plan for every float money column found."""
    return render_kobo_plan(float_fields(path), dialect)
