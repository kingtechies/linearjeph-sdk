// Package guard is the LOF request guard for net/http servers: one middleware that evaluates the signed policy bundle
// locally, classifies bots, verifies challenge passes, calls assess on money routes, sets security headers, runs the WAF
// heuristics, checks CSRF, rate limits, caps the body, protects against slow requests, tarpits confirmed bots and
// reports request events in the background. Standard library plus this SDK only.
//
// It fails open by default: if LOF is unreachable, slow or answers with an error, the request goes through and a
// warning is logged (set Config.FailClosed to refuse instead). Local checks (bundle rules, WAF, CSRF, rate limits,
// body limits) never depend on the network.
//
//	g, err := guard.New(guard.Config{Lof: client.Lof, BundleKey: os.Getenv("LOF_BUNDLE_KEY")})
//	defer g.Close(ctx)
//	http.ListenAndServe(":8080", g.Middleware(mux))
//
// chi:  r.Use(g.Middleware)
// gin:  r.Use(func(c *gin.Context) { if !g.Serve(c.Writer, c.Request, func(w http.ResponseWriter, r *http.Request) { c.Request = r; c.Next() }) { c.Abort() } })
// echo: e.Use(echo.WrapMiddleware(g.Middleware))
//
// For gin and echo the status is not observed by the guard (the framework owns the writer); call
// guard.FromContext(ctx).SetStatus(code) after the handler to include it in the reported events.
package guard

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kingtechies/linearjeph-sdk/go/lof"
	"github.com/kingtechies/linearjeph-sdk/go/products"
)

// JSON is a decoded JSON object.
type JSON = map[string]any

// Response headers set by the guard.
const (
	HeaderRequestID  = "LOF-Request-Id"
	HeaderChallenge  = "LOF-Challenge"
	HeaderDecision   = "LOF-Decision"
	HeaderPass       = "LOF-Challenge-Token" // request header (or cookie lof_pass) carrying the challenge pass token
	HeaderPassLegacy = "LOF-Pass"            // deprecated alias, read only when HeaderPass is absent
)

// CSRFConfig turns on CSRF protection for unsafe methods (POST, PUT, PATCH, DELETE). The token is bound to the session
// id; requests without a session id (not signed in) are not checked because there is no session to ride on.
type CSRFConfig struct {
	Secrets        [][]byte // first is used to issue; all verify (rotation). Each needs at least 32 bytes.
	SessionID      func(r *http.Request) string
	CookieName     string // default "lof_csrf"
	HeaderName     string // default "X-CSRF-Token"
	AllowedOrigins []string
	Exempt         func(r *http.Request) bool // for example requests authenticated by an Authorization header
}

// Config configures a Guard. Every field is optional except that something must feed the checks you want: Lof (or the
// individual function fields) for network calls and BundleKey (or Bundle) for the policy bundle.
type Config struct {
	// Lof is the LOF client; it fills Assess, Classify, VerifyPass, SendEvents and the bundle fetcher.
	Lof *products.Lof
	// Function overrides, mostly for tests and custom transports.
	Assess     func(ctx context.Context, req JSON) (JSON, error)
	Classify   func(ctx context.Context, req JSON) (JSON, error)
	VerifyPass func(ctx context.Context, token, ip, userAgent string) (JSON, error)
	SendEvents func(ctx context.Context, events []JSON) error
	// BundleKey (lofbk_...) verifies the policy bundle. Bundle may be set instead for a custom fetcher.
	BundleKey string
	Bundle    *lof.BundleClient

	FailClosed    bool          // refuse (503) when a needed LOF call fails; default fail open with a warning
	Timeout       time.Duration // each LOF call; default 800 ms
	BundleTimeout time.Duration // bundle refresh; default 2 s
	Logger        *slog.Logger  // default slog.Default(); always wrapped with PII redaction

	// ClientIP picks the client address. By default RemoteAddr; with TrustedProxies set, X-Forwarded-For is walked from
	// the right, skipping those proxies. IPHeader (for example "CF-Connecting-IP") is trusted only from a trusted proxy.
	ClientIP       func(r *http.Request) string
	TrustedProxies []string
	IPHeader       string
	CountryOf      func(r *http.Request) string // default: CF-IPCountry or X-Country-Code header
	ASNOf          func(r *http.Request) int64
	AccountOf      func(r *http.Request) string
	DeviceOf       func(r *http.Request) string // default: LOF-Device header

	// AssessBuilder builds the assess request for a route with assess_event. event is the route's event name (or object).
	// Return false to skip the call.
	AssessBuilder func(r *http.Request, event any, info *Info) (JSON, bool)
	OnReview      func(r *http.Request, assessment JSON)

	DisableHeaders bool
	Headers        lof.HeaderOptions
	WAF            lof.WAF
	WAFMode        string // default "report": off | report | block (a route's waf rule overrides)
	CSRF           *CSRFConfig

	Limiter     lof.RateLimiter // default in-memory
	GlobalRate  *lof.RateRule   // default 600 per IP per 60 s; set PerIP 0 to disable
	MaxBody     int64           // default 1 MiB
	BodyTimeout time.Duration   // read deadline for the request body; default 10 s (slow-request protection)
	Tarpit      time.Duration   // delay for confirmed bots before the 403; 0 = off (cap 30 s)
	MaxTarpits  int             // concurrent tarpits; default 500

	ClassifyAll   bool          // classify every request, not only routes with bot rules
	ClassifyCache time.Duration // default 10 s per ip+user agent

	EventQueue    int           // default 1024
	EventBatch    int           // default 100
	EventInterval time.Duration // default 2 s
	DisableEvents bool

	Now func() time.Time
}

// Info is what the guard learned about the request; read it with FromContext.
type Info struct {
	RequestID string
	ClientIP  string
	Nonce     string // CSP nonce for inline scripts
	Verdict   string
	Decision  lof.Verdict // what the guard decided; for bundle decisions exactly lof.Bundle.Decide's verdict
	Review    bool
	Assessed  JSON

	status atomic.Int64
}

// SetStatus records the final status for frameworks whose writer the guard cannot observe.
func (i *Info) SetStatus(code int) { i.status.Store(int64(code)) }

type ctxKey struct{}

// FromContext returns the Info the guard stored on the request context, or nil.
func FromContext(ctx context.Context) *Info {
	i, _ := ctx.Value(ctxKey{}).(*Info)
	return i
}

// Guard is the middleware. Create it with New and call Close on shutdown to flush events.
type Guard struct {
	cfg      Config
	log      *slog.Logger
	bundle   *lof.BundleClient
	limiter  lof.RateLimiter
	trusted  []netip.Prefix
	rep      *reporter
	tarpits  atomic.Int64
	warnMu   sync.Mutex
	warnAt   map[string]time.Time
	cacheMu  sync.Mutex
	cache    map[string]cachedVerdict
	headerFn func() (http.Header, string, error)
}

type cachedVerdict struct {
	res JSON
	exp time.Time
}

// New builds a Guard. It returns an error for settings that can never work (a bad trusted proxy CIDR, a CSRF secret that
// is too short, a bundle key of the wrong shape).
func New(cfg Config) (*Guard, error) {
	g := &Guard{cfg: cfg, warnAt: map[string]time.Time{}, cache: map[string]cachedVerdict{}}
	if cfg.Timeout <= 0 {
		g.cfg.Timeout = 800 * time.Millisecond
	}
	if cfg.BundleTimeout <= 0 {
		g.cfg.BundleTimeout = 2 * time.Second
	}
	if g.cfg.MaxBody <= 0 {
		g.cfg.MaxBody = 1 << 20
	}
	if g.cfg.BodyTimeout <= 0 {
		g.cfg.BodyTimeout = 10 * time.Second
	}
	if g.cfg.Tarpit > 30*time.Second {
		g.cfg.Tarpit = 30 * time.Second
	}
	if g.cfg.MaxTarpits <= 0 {
		g.cfg.MaxTarpits = 500
	}
	if g.cfg.WAFMode == "" {
		g.cfg.WAFMode = "report"
	}
	if g.cfg.ClassifyCache <= 0 {
		g.cfg.ClassifyCache = 10 * time.Second
	}
	base := cfg.Logger
	if base == nil {
		base = slog.Default()
	}
	g.log = slog.New(lof.NewRedactHandler(base.Handler()))
	for _, c := range cfg.TrustedProxies {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			a, err2 := netip.ParseAddr(c)
			if err2 != nil {
				return nil, errors.New("guard: bad trusted proxy " + c)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		g.trusted = append(g.trusted, p.Masked())
	}
	if cfg.CSRF != nil {
		if len(cfg.CSRF.Secrets) == 0 {
			return nil, errors.New("guard: CSRF needs at least one secret")
		}
		for _, s := range cfg.CSRF.Secrets {
			if len(s) < 32 {
				return nil, lof.ErrSecretTooShort
			}
		}
	}
	if cfg.Lof != nil {
		if g.cfg.Assess == nil {
			g.cfg.Assess = cfg.Lof.Assess
		}
		if g.cfg.Classify == nil {
			g.cfg.Classify = cfg.Lof.BotClassify
		}
		if g.cfg.VerifyPass == nil {
			g.cfg.VerifyPass = cfg.Lof.BotVerify
		}
		if g.cfg.SendEvents == nil {
			g.cfg.SendEvents = func(ctx context.Context, ev []JSON) error { _, err := cfg.Lof.NetEvents(ctx, ev); return err }
		}
	}
	g.bundle = cfg.Bundle
	if g.bundle == nil && cfg.BundleKey != "" {
		if cfg.Lof == nil {
			return nil, errors.New("guard: BundleKey needs Lof (or set Bundle with a Fetch)")
		}
		if !strings.HasPrefix(cfg.BundleKey, lof.BundleKeyPrefix) || len(cfg.BundleKey) != len(lof.BundleKeyPrefix)+43 {
			return nil, lof.ErrBundleKey
		}
		g.bundle = &lof.BundleClient{Fetch: cfg.Lof.BundleFetcher(), Key: cfg.BundleKey}
	}
	g.limiter = cfg.Limiter
	if g.limiter == nil {
		g.limiter = lof.NewMemoryRateLimiter(100000)
	}
	if g.cfg.GlobalRate == nil {
		g.cfg.GlobalRate = &lof.RateRule{PerIP: 600, WindowS: 60}
	}
	if !cfg.DisableHeaders {
		if _, _, err := lof.SecureHeaders(cfg.Headers); err != nil {
			return nil, err
		}
	}
	if !cfg.DisableEvents && g.cfg.SendEvents != nil {
		q, b, iv := cfg.EventQueue, cfg.EventBatch, cfg.EventInterval
		if q <= 0 {
			q = 1024
		}
		if b <= 0 {
			b = 100
		}
		if iv <= 0 {
			iv = 2 * time.Second
		}
		send := g.cfg.SendEvents
		g.rep = newReporter(q, b, iv, 5*time.Second, func(ctx context.Context, batch []map[string]any) {
			if err := send(ctx, batch); err != nil {
				g.warn("events", "could not report events", "err", err)
			}
		})
	}
	return g, nil
}

// Close flushes queued events and stops the reporter. Call it on shutdown.
func (g *Guard) Close(ctx context.Context) error {
	if g.rep == nil {
		return nil
	}
	return g.rep.Close(ctx)
}

// Flush sends queued events now.
func (g *Guard) Flush(ctx context.Context) error {
	if g.rep == nil {
		return nil
	}
	return g.rep.Flush(ctx)
}

// DroppedEvents is how many events were dropped because the queue was full.
func (g *Guard) DroppedEvents() int64 {
	if g.rep == nil {
		return 0
	}
	return g.rep.dropped.Load()
}

func (g *Guard) now() time.Time {
	if g.cfg.Now != nil {
		return g.cfg.Now()
	}
	return time.Now()
}

// warn logs at most once a minute per key, so an outage does not flood the log.
func (g *Guard) warn(key, msg string, args ...any) {
	g.warnMu.Lock()
	last := g.warnAt[key]
	now := time.Now()
	ok := now.Sub(last) > time.Minute
	if ok {
		g.warnAt[key] = now
	}
	g.warnMu.Unlock()
	if ok {
		g.log.Warn("lof guard: "+msg, args...)
	}
}

// Middleware is the net/http middleware.
func (g *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.Serve(w, r, next.ServeHTTP)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (s *statusWriter) WriteHeader(c int) {
	if !s.wrote {
		s.status, s.wrote = c, true
	}
	s.ResponseWriter.WriteHeader(c)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if !s.wrote {
		s.status, s.wrote = 200, true
	}
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach Flush, Hijack and deadlines on the real writer.
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func newRequestID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "lofr_" + hex.EncodeToString(b)
}

// Serve runs the guard for one request and calls next only when the request may continue; it returns true when it did.
// Middleware is Serve wrapped for net/http; use Serve directly from frameworks with their own handler types.
func (g *Guard) Serve(w http.ResponseWriter, r *http.Request, next func(http.ResponseWriter, *http.Request)) bool {
	info := &Info{RequestID: newRequestID()}
	w.Header().Set(HeaderRequestID, info.RequestID)
	ip := g.clientIP(r)
	info.ClientIP = ip
	ctx := context.WithValue(r.Context(), ctxKey{}, info)
	r = r.WithContext(ctx)
	sw := &statusWriter{ResponseWriter: w, status: 200}
	defer func() {
		code := sw.status
		if c := int(info.status.Load()); c != 0 {
			code = c
		}
		g.report(r, ip, code)
	}()

	if !g.cfg.DisableHeaders {
		h, nonce, err := lof.SecureHeaders(g.headerOpts())
		if err == nil {
			lof.ApplyHeaders(sw.Header(), h)
			info.Nonce = nonce
		}
	}
	// Slow-request protection: a hard deadline for reading the body, on top of the server's own timeouts.
	_ = http.NewResponseController(sw).SetReadDeadline(g.now().Add(g.cfg.BodyTimeout))

	req := lof.Request{Method: r.Method, Path: r.URL.Path, IP: ip, UA: r.UserAgent(), At: g.now().Unix()}
	if r.ContentLength >= 0 && !(r.ContentLength == 0 && r.Body != nil && r.Body != http.NoBody) {
		kb := (r.ContentLength + 1023) / 1024 // whole KiB, rounded up: 64 KiB + 1 byte is over a 64 KiB limit
		req.BodyKB = &kb
	}
	if g.cfg.CountryOf != nil {
		req.Country = g.cfg.CountryOf(r)
	} else {
		req.Country = firstHeader(r, "CF-IPCountry", "X-Country-Code")
		if req.Country == "XX" || req.Country == "T1" {
			req.Country = ""
		}
	}
	if g.cfg.ASNOf != nil {
		if n := g.cfg.ASNOf(r); n != 0 {
			req.ASN = &n
		}
	}
	if g.cfg.AccountOf != nil {
		req.AccountRef = g.cfg.AccountOf(r)
	}
	if g.cfg.DeviceOf != nil {
		req.DeviceToken = g.cfg.DeviceOf(r)
	} else {
		req.DeviceToken = r.Header.Get("LOF-Device")
	}
	req.JA3, req.JA4 = r.Header.Get("X-JA3"), r.Header.Get("X-JA4")

	// Cheap global limit first: it protects the paid classify and assess calls from floods. It is the guard's own
	// limit, not a bundle rule.
	if gr := g.cfg.GlobalRate; gr != nil && gr.PerIP > 0 && ip != "" {
		w2 := time.Duration(gr.WindowS) * time.Second
		if w2 <= 0 {
			w2 = time.Minute
		}
		if ok, ra := g.limiter.Allow("g:ip:"+ip, gr.PerIP, w2); !ok {
			g.respond(sw, r, info, lof.Verdict{Decision: string(lof.ActionRateLimited), Rule: "global", Reason: "rate_global"}, ra)
			return false
		}
	}

	var b *lof.Bundle
	if g.bundle != nil {
		bctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), g.cfg.BundleTimeout)
		bb, err := g.bundle.Get(bctx)
		cancel()
		if err != nil {
			g.warn("bundle", "policy bundle unavailable, using the last good copy or allowing", "err", err)
		}
		b = bb
		if b == nil && g.cfg.FailClosed {
			info.Decision = lof.Verdict{Decision: string(lof.ActionBlock), Reason: "guard_unavailable"}
			g.respondStatus(sw, info, http.StatusServiceUnavailable, "guard_unavailable", "Security policy is unavailable. Try again shortly.")
			return false
		}
	}

	var route *lof.Route
	if b != nil {
		route = b.Match(r.Method, r.URL.Path)
	}
	needBot := g.cfg.ClassifyAll
	needPass := false
	if route != nil {
		needBot = needBot || route.Rules.Bots != "" || route.Rules.AIAgents != ""
		needPass = route.Rules.RequireChallenge || route.Rules.Bots == "challenge" || route.Rules.AIAgents == "challenge"
	}
	if tok := passToken(r); tok != "" && (needPass || needBot) && g.cfg.VerifyPass != nil {
		vctx, cancel := context.WithTimeout(r.Context(), g.cfg.Timeout)
		res, err := g.cfg.VerifyPass(vctx, tok, ip, r.UserAgent())
		cancel()
		switch {
		case err != nil:
			g.warn("verify", "pass verification failed, treating as no pass", "err", err)
		case truthy(res["valid"]):
			req.ChallengePassd = true
			if req.BotVerdict == "" {
				req.BotVerdict = str(res["verdict"])
			}
		}
	}
	if needBot && g.cfg.Classify != nil && !req.ChallengePassd {
		if v, ok := g.classify(r, ip, req.AccountRef); ok {
			req.BotVerdict = v
		} else if g.cfg.FailClosed {
			g.respondStatus(sw, info, http.StatusServiceUnavailable, "guard_unavailable", "Security check is unavailable. Try again shortly.")
			return false
		}
	}
	info.Verdict = req.BotVerdict

	// Route rate rules: the local limiter counts, the evaluator decides. A refused hit is reported as limit+1, which is
	// exactly what the server's "count > limit" test needs; RetryAfter comes from the limiter.
	var retryAfter time.Duration
	if route != nil && route.Rules.Rate != nil {
		rr := route.Rules.Rate
		win := time.Duration(rr.WindowS) * time.Second
		if win <= 0 {
			win = time.Minute
		}
		if rr.PerIP > 0 && ip != "" {
			req.RateIPCount = 1
			if ok, ra := g.limiter.Allow("rt:"+route.ID+":ip:"+ip, rr.PerIP, win); !ok {
				req.RateIPCount, retryAfter = int64(rr.PerIP)+1, ra
			}
		}
		if rr.PerAccount > 0 && req.AccountRef != "" {
			req.RateAcctCount = 1
			if ok, ra := g.limiter.Allow("rt:"+route.ID+":acct:"+req.AccountRef, rr.PerAccount, win); !ok {
				req.RateAcctCount = int64(rr.PerAccount) + 1
				if ra > retryAfter {
					retryAfter = ra
				}
			}
		}
	}

	// The bundle decides (lof.Bundle.Decide is the server evaluator). A route with a waf rule needs the WAF result
	// first, and the WAF reads the body, so a request the bundle refuses anyway is answered before its body is read,
	// unless the only refusal is require_challenge, which the server checks after the WAF.
	dec := lof.Verdict{Decision: string(lof.ActionAllow), Reason: "no_bundle"}
	if b != nil {
		dec = b.Decide(req)
	}
	routeWAF := ""
	if route != nil {
		routeWAF = route.Rules.WAF
	}
	if dec.Decision != string(lof.ActionAllow) && !(dec.Reason == "challenge_required" && (routeWAF == "report" || routeWAF == "block")) {
		g.respond(sw, r, info, dec, retryAfter)
		return false
	}

	// Body limit: the route's max_body_kb (already judged by Content-Length above) caps streamed bodies too.
	maxBody := g.cfg.MaxBody
	if route != nil && route.HasMaxBody() {
		maxBody = route.Rules.MaxBodyKB * 1024
	}
	if r.ContentLength > maxBody {
		g.respondStatus(sw, info, http.StatusRequestEntityTooLarge, "body_too_large", "The request body is too large.")
		return false
	}
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(sw, r.Body, maxBody)
	}

	// WAF heuristics. A route waf rule (off | report | block) hands the hit to the evaluator; without one the guard's
	// own WAFMode applies.
	mode := g.cfg.WAFMode
	if routeWAF != "" {
		mode = routeWAF
	}
	if mode != "off" {
		var body []byte
		if hasBody(r) && wafBodyType(r.Header.Get("Content-Type")) {
			var err error
			body, err = io.ReadAll(r.Body)
			if err != nil {
				var mbe *http.MaxBytesError
				if errors.As(err, &mbe) {
					g.respondStatus(sw, info, http.StatusRequestEntityTooLarge, "body_too_large", "The request body is too large.")
				} else {
					g.respondStatus(sw, info, http.StatusRequestTimeout, "body_timeout", "The request body was not received in time.")
				}
				return false
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		res := g.cfg.WAF.Inspect(r.URL.Path, r.URL.RawQuery, body, r.Header.Get("Content-Type"))
		if res.Block {
			classes := wafClasses(res)
			if routeWAF != "" && b != nil {
				req.WAFHit = classes
				if req.WAFHit == "" {
					req.WAFHit = "waf"
				}
				dec = b.Decide(req)
				g.log.Info("lof guard: waf hit", "request_id", info.RequestID, "classes", classes, "score", res.Score, "path", r.URL.Path, "decision", dec.Decision)
			} else if mode == "block" {
				g.log.Warn("lof guard: waf block", "request_id", info.RequestID, "classes", classes, "score", res.Score, "path", r.URL.Path)
				g.respond(sw, r, info, lof.Verdict{Decision: string(lof.ActionBlock), Rule: "guard.waf", Reason: "waf_block"}, 0)
				return false
			} else {
				sw.Header().Set("LOF-WAF", "report")
				g.log.Info("lof guard: waf would block", "request_id", info.RequestID, "classes", classes, "score", res.Score, "path", r.URL.Path)
			}
		}
	}
	if dec.Reason == "report:waf" {
		sw.Header().Set("LOF-WAF", "report")
	}
	info.Decision = dec
	if dec.Reason == "ban_review" {
		info.Review = true
		sw.Header().Set(HeaderDecision, "review")
	}
	if dec.Decision != string(lof.ActionAllow) {
		g.respond(sw, r, info, dec, retryAfter)
		return false
	}

	// CSRF on unsafe methods.
	if c := g.cfg.CSRF; c != nil && unsafeMethod(r.Method) && (c.Exempt == nil || !c.Exempt(r)) {
		if !g.csrfOK(r) {
			g.respond(sw, r, info, lof.Verdict{Decision: string(lof.ActionBlock), Rule: "guard.csrf", Reason: "csrf"}, 0)
			return false
		}
	}

	// Assess on money routes.
	if route != nil && route.Rules.AssessEvent != nil && g.cfg.Assess != nil {
		if stop := g.assess(sw, r, info, route); stop {
			return false
		}
	}

	next(sw, r)
	return true
}

func (g *Guard) headerOpts() lof.HeaderOptions { return g.cfg.Headers }

func wafBodyType(ct string) bool {
	ct = strings.ToLower(ct)
	return ct == "" || strings.Contains(ct, "json") || strings.Contains(ct, "x-www-form-urlencoded") || strings.HasPrefix(ct, "text/") || strings.Contains(ct, "xml")
}

func hasBody(r *http.Request) bool {
	return r.Body != nil && r.Body != http.NoBody && r.Method != http.MethodGet && r.Method != http.MethodHead
}

func unsafeMethod(m string) bool {
	switch m {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

func wafClasses(res lof.WAFResult) string {
	seen := map[string]bool{}
	var out []string
	for _, f := range res.Findings {
		if !seen[f.Class] {
			seen[f.Class] = true
			out = append(out, f.Class)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func firstHeader(r *http.Request, names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(r.Header.Get(n)); v != "" {
			return v
		}
	}
	return ""
}

func truthy(v any) bool { b, _ := v.(bool); return b }

func str(v any) string { s, _ := v.(string); return s }

func passToken(r *http.Request) string {
	if t := strings.TrimSpace(r.Header.Get(HeaderPass)); t != "" && len(t) < 2048 {
		return t
	}
	if t := strings.TrimSpace(r.Header.Get(HeaderPassLegacy)); t != "" && len(t) < 2048 {
		return t
	}
	if c, err := r.Cookie("lof_pass"); err == nil && len(c.Value) < 2048 {
		return c.Value
	}
	return ""
}

// ---- client address ----------------------------------------------------------------------------------------------

func (g *Guard) clientIP(r *http.Request) string {
	if g.cfg.ClientIP != nil {
		return g.cfg.ClientIP(r)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return ""
	}
	peer = peer.Unmap()
	if len(g.trusted) == 0 || !prefixesContain(g.trusted, peer) {
		return peer.String()
	}
	if g.cfg.IPHeader != "" {
		if a, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get(g.cfg.IPHeader))); err == nil {
			return a.Unmap().String()
		}
	}
	// X-Forwarded-For: the client is the right-most address that is not one of our own proxies.
	parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			break // garbage in the chain: stop trusting it, fall back to the peer
		}
		a = a.Unmap()
		if !prefixesContain(g.trusted, a) {
			return a.String()
		}
	}
	return peer.String()
}

func prefixesContain(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ---- classify ----------------------------------------------------------------------------------------------------

var classifyHeaders = []string{"accept", "accept-language", "accept-encoding", "sec-ch-ua", "sec-ch-ua-platform", "sec-ch-ua-mobile",
	"sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "upgrade-insecure-requests", "connection", "dnt", "x-requested-with", "referer", "origin"}

func (g *Guard) classify(r *http.Request, ip, account string) (string, bool) {
	key := ip + "|" + r.UserAgent()
	now := time.Now()
	g.cacheMu.Lock()
	if c, ok := g.cache[key]; ok && now.Before(c.exp) {
		g.cacheMu.Unlock()
		return str(c.res["verdict"]), true
	}
	g.cacheMu.Unlock()
	hdr := JSON{}
	for _, n := range classifyHeaders {
		if v := r.Header.Get(n); v != "" {
			hdr[n] = clip(v, 256)
		}
	}
	names := make([]string, 0, len(r.Header))
	for k := range r.Header {
		names = append(names, strings.ToLower(k))
	}
	sort.Strings(names)
	req := JSON{"ip": ip, "user_agent": clip(r.UserAgent(), 512), "headers": hdr, "header_names": names, "path": clip(r.URL.Path, 512)}
	if account != "" {
		req["account_ref"] = account
	}
	ctx, cancel := context.WithTimeout(r.Context(), g.cfg.Timeout)
	defer cancel()
	res, err := g.cfg.Classify(ctx, req)
	if err != nil {
		g.warn("classify", "bot classification failed, continuing without a verdict", "err", err)
		return "", false
	}
	g.cacheMu.Lock()
	if len(g.cache) > 10000 {
		for k, c := range g.cache {
			if now.After(c.exp) {
				delete(g.cache, k)
			}
		}
		if len(g.cache) > 10000 {
			g.cache = map[string]cachedVerdict{}
		}
	}
	g.cache[key] = cachedVerdict{res: res, exp: now.Add(g.cfg.ClassifyCache)}
	g.cacheMu.Unlock()
	return str(res["verdict"]), true
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// DeclaredAIAgent is true for user agents that announce themselves as AI crawlers or agents. It is a cheap local hint
// for your own logging; the guard does not feed it into decisions (the bundle's ai_agent_uas list and classify do, so
// the guard decides exactly what the server would).
func DeclaredAIAgent(ua string) bool {
	l := strings.ToLower(ua)
	for _, s := range aiAgentUAs {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

var aiAgentUAs = []string{"gptbot", "chatgpt-user", "oai-searchbot", "claudebot", "claude-user", "claude-web", "anthropic-ai", "perplexitybot",
	"perplexity-user", "google-extended", "ccbot", "bytespider", "meta-externalagent", "cohere-ai", "ai2bot", "diffbot", "youbot", "mistralai-user",
	"amazonbot", "applebot-extended", "duckassistbot", "operator", "browser-use", "agentic"}

// ---- assess ------------------------------------------------------------------------------------------------------

func (g *Guard) assess(w *statusWriter, r *http.Request, info *Info, route *lof.Route) (stop bool) {
	var req JSON
	ok := true
	if g.cfg.AssessBuilder != nil {
		req, ok = g.cfg.AssessBuilder(r, route.Rules.AssessEvent, info)
	} else {
		req = defaultAssessRequest(r, route.Rules.AssessEvent, info)
	}
	if !ok || req == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), g.cfg.Timeout)
	defer cancel()
	res, err := g.cfg.Assess(ctx, req)
	if err != nil {
		g.warn("assess", "assess failed", "err", err)
		if g.cfg.FailClosed {
			g.respondStatus(w, info, http.StatusServiceUnavailable, "guard_unavailable", "Security check is unavailable. Try again shortly.")
			return true
		}
		return false
	}
	info.Assessed = res
	switch str(res["decision"]) {
	case "deny":
		g.respond(w, r, info, lof.Verdict{Decision: string(lof.ActionBlock), Rule: "route:" + route.ID + ".assess", Reason: "assess_deny"}, 0)
		return true
	case "step_up":
		w.Header().Set(HeaderChallenge, "step_up")
		g.respond(w, r, info, lof.Verdict{Decision: string(lof.ActionChallenge), Rule: "route:" + route.ID + ".assess", Reason: "assess_step_up"}, 0)
		return true
	case "review":
		info.Review = true
		w.Header().Set(HeaderDecision, "review")
		if g.cfg.OnReview != nil {
			g.cfg.OnReview(r, res)
		}
	}
	return false
}

func defaultAssessRequest(r *http.Request, event any, info *Info) JSON {
	req := JSON{"event_id": info.RequestID, "ip": info.ClientIP, "user_agent": clip(r.UserAgent(), 256)}
	switch e := event.(type) {
	case string:
		req["event"] = e
	case map[string]any:
		for k, v := range e {
			req[k] = v
		}
		if _, ok := req["event"]; !ok {
			return nil
		}
	default:
		return nil
	}
	return req
}

// ---- CSRF --------------------------------------------------------------------------------------------------------

func (g *Guard) csrfOK(r *http.Request) bool {
	c := g.cfg.CSRF
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		if err != nil {
			return false
		}
		if !strings.EqualFold(u.Host, r.Host) {
			allowed := false
			for _, a := range c.AllowedOrigins {
				if strings.EqualFold(a, o) {
					allowed = true
				}
			}
			if !allowed {
				return false
			}
		}
	}
	sid := ""
	if c.SessionID != nil {
		sid = c.SessionID(r)
	}
	if sid == "" {
		return true // no session, nothing to ride
	}
	cookie, header := c.cookieName(), c.headerName()
	ck, err := r.Cookie(cookie)
	if err != nil {
		return false
	}
	return lof.VerifyCSRFPair(ck.Value, r.Header.Get(header), sid, c.Secrets...) == nil
}

func (c *CSRFConfig) cookieName() string {
	if c.CookieName != "" {
		return c.CookieName
	}
	return "lof_csrf"
}

func (c *CSRFConfig) headerName() string {
	if c.HeaderName != "" {
		return c.HeaderName
	}
	return "X-CSRF-Token"
}

// IssueCSRF sets the double-submit cookie for the session and returns the token for your page or API to echo in the
// X-CSRF-Token header. The cookie is readable by your own JavaScript on purpose (that is how double submit works).
func (g *Guard) IssueCSRF(w http.ResponseWriter, r *http.Request) (string, error) {
	c := g.cfg.CSRF
	if c == nil || c.SessionID == nil {
		return "", errors.New("guard: CSRF is not configured")
	}
	tok, err := lof.IssueCSRF(c.SessionID(r), c.Secrets[0])
	if err != nil {
		return "", err
	}
	ck, err := lof.BuildCookie(lof.CookieOptions{Name: c.cookieName(), Value: tok, ReadByJS: true, SameSite: http.SameSiteLaxMode})
	if err != nil {
		return "", err
	}
	http.SetCookie(w, ck)
	return tok, nil
}

// ---- responses ---------------------------------------------------------------------------------------------------

func (g *Guard) report(r *http.Request, ip string, status int) {
	if g.rep == nil {
		return
	}
	g.rep.offer(Event{IP: ip, Path: clip(r.URL.Path, 512), Status: status, UA: clip(r.UserAgent(), 256), At: g.now()})
}

var reasonText = map[string]string{
	"ban_block": "Access denied.", "ban_challenge": "Verification required.", "ban_step_up": "Additional verification required.",
	"indicator": "Access denied.", "maintenance": "The service is under maintenance. Try again later.", "vpatch": "The request was refused by security policy.",
	"money_locked": "Payments are temporarily unavailable.", "ip_deny": "Access denied.", "ip_not_allowed": "Access denied.",
	"country_deny": "Access is not available from your location.", "country_not_allowed": "Access is not available from your location.",
	"asn_deny": "Access denied.", "tor": "Access from anonymising networks is not allowed here.", "datacenter": "Automated access is not allowed here.",
	"ai_agent_block": "Automated agents are not allowed here.", "ai_agent_challenge": "Verification required.",
	"bot_block": "Automated access is not allowed here.", "bot_challenge": "Verification required.",
	"rate_ip": "Too many requests. Slow down.", "rate_account": "Too many requests. Slow down.", "rate_global": "Too many requests. Slow down.",
	"outside_hours": "This area is not available at this time.", "body_too_large": "The request body is too large.",
	"waf_block": "The request was refused by security policy.", "csrf": "The request could not be verified.",
	"challenge_required": "Verification required.", "assess_deny": "The request was refused by security policy.",
	"assess_step_up": "Additional verification required.",
}

// respond maps a verdict to HTTP as contract §R says: challenge 401 with "LOF-Challenge: required", block 403,
// rate_limited 429 with Retry-After, and a confirmed bot or AI agent block is tarpitted (delay, then 403) when
// Config.Tarpit is set. The error code in the body is the evaluator's reason ("rate_limited" for every rate limit).
func (g *Guard) respond(w http.ResponseWriter, r *http.Request, info *Info, d lof.Verdict, retryAfter time.Duration) {
	info.Decision = d
	switch lof.Action(d.Decision) {
	case lof.ActionChallenge:
		if w.Header().Get(HeaderChallenge) == "" {
			w.Header().Set(HeaderChallenge, "required")
		}
		g.respondStatus(w, info, http.StatusUnauthorized, d.Reason, textFor(d.Reason))
	case lof.ActionRateLimited:
		secs := int(retryAfter/time.Second) + 1
		if retryAfter <= 0 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		g.respondStatus(w, info, http.StatusTooManyRequests, "rate_limited", textFor(d.Reason))
	default:
		if g.cfg.Tarpit > 0 && (d.Reason == "bot_block" || d.Reason == "ai_agent_block") {
			g.tarpit(r)
		}
		g.respondStatus(w, info, http.StatusForbidden, d.Reason, textFor(d.Reason))
	}
}

func textFor(reason string) string {
	if t, ok := reasonText[reason]; ok {
		return t
	}
	return "The request was refused by security policy."
}

// tarpit delays the answer to a confirmed bot (slow responses teach the attacker less than fast 403s), bounded in time
// and in the number of requests held at once so it cannot be turned into a resource exhaustion against you.
func (g *Guard) tarpit(r *http.Request) {
	if g.tarpits.Add(1) > int64(g.cfg.MaxTarpits) {
		g.tarpits.Add(-1)
		return
	}
	defer g.tarpits.Add(-1)
	t := time.NewTimer(g.cfg.Tarpit)
	defer t.Stop()
	select {
	case <-t.C:
	case <-r.Context().Done():
	}
}

func (g *Guard) respondStatus(w http.ResponseWriter, info *Info, status int, code, msg string) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": code, "message": msg}, "request_id": info.RequestID})
}
