package products

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/kingtechies/linearjeph-sdk/go/lof"
)

// LOF v2 client methods (CONTRACT-v2 §F): cases, regulatory report drafts, webhooks, sanctions screening, the
// tokenization vault, the tamper-evident audit log, custom rules, bot classification, the policy bundle and the ban
// center. Every write carries an Idempotency-Key (see WithIdempotencyKey) and retries like the v1 writes.

// LofSignatureHeader is the header LOF signs webhook deliveries with: t=<unix>,v1=<hex hmac-sha256(secret, "<t>.<body>")>.
const LofSignatureHeader = "LOF-Signature"

func lofSeg(id, what string) (string, error) {
	if id == "" || len(id) > 128 || !cardID.MatchString(id) {
		return "", errors.New("linearjeph: " + what + " is not valid")
	}
	return url.PathEscape(id), nil
}

func setIf(q Query, k, v string) {
	if v != "" {
		q[k] = v
	}
}

func setInt(q Query, k string, n int) {
	if n > 0 {
		q[k] = strconv.Itoa(n)
	}
}

// once sends one request with no retry, for the hot path of a request guard where a slow answer must not stall users.
func (l *Lof) once(ctx context.Context, method, path string, body any) (JSON, error) {
	return l.c.RequestWithHeaders(ctx, method, lofBase+path, body, nil, nil)
}

// ---- cases (§A) --------------------------------------------------------------------------------------------------

// Cases lists cases. status (open, assigned, resolved) filters when not empty.
func (l *Lof) Cases(ctx context.Context, status string, limit, offset int) (JSON, error) {
	q := Query{}
	setIf(q, "status", status)
	setInt(q, "limit", limit)
	setInt(q, "offset", offset)
	return l.get(ctx, "/cases", q)
}

// Case returns one case.
func (l *Lof) Case(ctx context.Context, id string) (JSON, error) {
	s, err := lofSeg(id, "case id")
	if err != nil {
		return nil, err
	}
	return l.get(ctx, "/cases/"+s, nil)
}

// CaseAssign assigns a case to an analyst.
func (l *Lof) CaseAssign(ctx context.Context, id, assigneeEmail string) (JSON, error) {
	s, err := lofSeg(id, "case id")
	if err != nil {
		return nil, err
	}
	if assigneeEmail == "" {
		return nil, errors.New("linearjeph: assignee_email is required")
	}
	return l.write(ctx, "POST", "/cases/"+s+"/assign", JSON{"assignee_email": assigneeEmail}, "")
}

// CaseNote adds a note to a case.
func (l *Lof) CaseNote(ctx context.Context, id, text string) (JSON, error) {
	s, err := lofSeg(id, "case id")
	if err != nil {
		return nil, err
	}
	if text == "" {
		return nil, errors.New("linearjeph: note text is required")
	}
	return l.write(ctx, "POST", "/cases/"+s+"/notes", JSON{"text": text}, "")
}

// CaseResolve closes a case. resolution is confirmed_fraud, false_positive or escalated. With reportToConsortium true a
// consortium report is filed for the case identifiers (staff still review it); category is then needed.
func (l *Lof) CaseResolve(ctx context.Context, id, resolution, note string, reportToConsortium bool, category string) (JSON, error) {
	s, err := lofSeg(id, "case id")
	if err != nil {
		return nil, err
	}
	switch resolution {
	case "confirmed_fraud", "false_positive", "escalated":
	default:
		return nil, errors.New("linearjeph: resolution must be confirmed_fraud, false_positive or escalated")
	}
	body := JSON{"resolution": resolution, "note": note}
	if reportToConsortium {
		body["report_to_consortium"] = true
		setIfJSON(body, "category", category)
	}
	return l.write(ctx, "POST", "/cases/"+s+"/resolve", body, "")
}

func setIfJSON(j JSON, k, v string) {
	if v != "" {
		j[k] = v
	}
}

// ---- report drafts (§A) --------------------------------------------------------------------------------------------

// ReportSTR drafts a suspicious transaction report from cases. It is a DRAFT: submit it through your own NFIU goAML
// account; LOF never files anything.
func (l *Lof) ReportSTR(ctx context.Context, caseIDs []string, narrative string) (JSON, error) {
	if len(caseIDs) == 0 {
		return nil, errors.New("linearjeph: case_ids is required")
	}
	return l.write(ctx, "POST", "/reports/str", JSON{"case_ids": caseIDs, "narrative": narrative}, "")
}

// ReportCTR drafts a currency transaction report for from..to (YYYY-MM-DD).
func (l *Lof) ReportCTR(ctx context.Context, from, to string) (JSON, error) {
	if from == "" || to == "" {
		return nil, errors.New("linearjeph: from and to are required")
	}
	return l.write(ctx, "POST", "/reports/ctr", JSON{"from": from, "to": to}, "")
}

// ReportDrafts lists report drafts.
func (l *Lof) ReportDrafts(ctx context.Context) (JSON, error) { return l.get(ctx, "/reports", nil) }

// ReportDownload returns a draft as raw bytes. format is json, csv or xml (a goAML-shaped draft, not a filing).
func (l *Lof) ReportDownload(ctx context.Context, id, format string) ([]byte, error) {
	s, err := lofSeg(id, "report id")
	if err != nil {
		return nil, err
	}
	switch format {
	case "json", "csv", "xml":
	default:
		return nil, errors.New("linearjeph: format must be json, csv or xml")
	}
	return l.c.Download(ctx, lofBase+"/reports/"+s+"/download", Query{"format": format})
}

// ---- webhooks (§A) -------------------------------------------------------------------------------------------------

// Webhooks lists your webhook endpoints.
func (l *Lof) Webhooks(ctx context.Context) (JSON, error) { return l.get(ctx, "/webhooks", nil) }

// WebhookCreate registers an https endpoint for events (assessment.decided, case.opened, case.resolved,
// consortium.hit, recon.break, posture.red). The answer carries the whsec_ secret once.
func (l *Lof) WebhookCreate(ctx context.Context, endpoint string, events []string) (JSON, error) {
	if endpoint == "" || len(events) == 0 {
		return nil, errors.New("linearjeph: url and events are required")
	}
	return l.write(ctx, "POST", "/webhooks", JSON{"url": endpoint, "events": events}, "")
}

// WebhookDelete removes an endpoint.
func (l *Lof) WebhookDelete(ctx context.Context, id string) (JSON, error) {
	s, err := lofSeg(id, "webhook id")
	if err != nil {
		return nil, err
	}
	return l.write(ctx, "DELETE", "/webhooks/"+s, nil, "")
}

// WebhookTest sends a test delivery.
func (l *Lof) WebhookTest(ctx context.Context, id string) (JSON, error) {
	s, err := lofSeg(id, "webhook id")
	if err != nil {
		return nil, err
	}
	return l.write(ctx, "POST", "/webhooks/"+s+"/test", JSON{}, "")
}

// WebhookDeliveries lists recent deliveries of an endpoint.
func (l *Lof) WebhookDeliveries(ctx context.Context, id string) (JSON, error) {
	s, err := lofSeg(id, "webhook id")
	if err != nil {
		return nil, err
	}
	return l.get(ctx, "/webhooks/"+s+"/deliveries", nil)
}

// VerifyWebhook checks the LOF-Signature header of a delivery against your whsec_ secret (alias of lof.VerifyWebhook
// with the current time and a five minute tolerance).
func (l *Lof) VerifyWebhook(secret string, body []byte, header string) bool {
	return VerifyLofWebhook(secret, body, header, time.Now().Unix(), 300)
}

// VerifyLofWebhook is lof.VerifyWebhook for the LOF-Signature header.
func VerifyLofWebhook(secret string, body []byte, header string, now, toleranceS int64) bool {
	return lof.VerifyWebhook(secret, body, header, now, toleranceS)
}

// ReadLofWebhook reads a webhook request (at most maxBytes, default 1 MiB) and verifies its LOF-Signature header. It
// returns the body only when the signature is valid; answer 400 otherwise and never act on the payload.
func ReadLofWebhook(r *http.Request, secret string, maxBytes int64) ([]byte, bool) {
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil || int64(len(body)) > maxBytes {
		return nil, false
	}
	if !VerifyLofWebhook(secret, body, r.Header.Get(LofSignatureHeader), time.Now().Unix(), 300) {
		return nil, false
	}
	return body, true
}

// ---- screening (§B) ------------------------------------------------------------------------------------------------

// Screen checks a name against the sanctions lists (OFAC SDN, UN consolidated) and your custom lists. kind is person or
// entity; dob (YYYY-MM-DD or a year), country and threshold (0 = server default 85) are optional.
func (l *Lof) Screen(ctx context.Context, name, kind, dob, country string, threshold int) (JSON, error) {
	if name == "" {
		return nil, errors.New("linearjeph: name is required")
	}
	if kind != "person" && kind != "entity" {
		return nil, errors.New("linearjeph: kind must be person or entity")
	}
	body := JSON{"name": name, "kind": kind}
	setIfJSON(body, "dob", dob)
	setIfJSON(body, "country", country)
	if threshold > 0 {
		body["threshold"] = threshold
	}
	return l.write(ctx, "POST", "/screen", body, "")
}

// ScreenStatus returns list versions and counts.
func (l *Lof) ScreenStatus(ctx context.Context) (JSON, error) {
	return l.get(ctx, "/screen/status", nil)
}

// ScreenLists returns your custom lists.
func (l *Lof) ScreenLists(ctx context.Context) (JSON, error) { return l.get(ctx, "/screen/lists", nil) }

// ScreenListCreate creates a custom list: entries are {name, dob?, note?}.
func (l *Lof) ScreenListCreate(ctx context.Context, name string, entries []JSON) (JSON, error) {
	if name == "" {
		return nil, errors.New("linearjeph: list name is required")
	}
	if entries == nil {
		entries = []JSON{}
	}
	return l.write(ctx, "POST", "/screen/lists", JSON{"name": name, "entries": entries}, "")
}

// ScreenListDelete removes a custom list.
func (l *Lof) ScreenListDelete(ctx context.Context, id string) (JSON, error) {
	s, err := lofSeg(id, "list id")
	if err != nil {
		return nil, err
	}
	return l.write(ctx, "DELETE", "/screen/lists/"+s, nil, "")
}

// ---- vault (§C) ----------------------------------------------------------------------------------------------------

// VaultTokenize stores a sensitive value and returns {token: "lofv_...", masked, kind}. kind is bvn, nin, phone, email,
// address, dob, account, id_document or free_text. Card numbers are refused by the server (PCI scope).
func (l *Lof) VaultTokenize(ctx context.Context, kind, value string) (JSON, error) {
	if kind == "" || value == "" {
		return nil, errors.New("linearjeph: kind and value are required")
	}
	return l.write(ctx, "POST", "/vault/tokenize", JSON{"kind": kind, "value": value}, "")
}

// VaultDetokenize returns the original value. It needs an API key with the lof_vault scope and a reason, which is
// audited. Never log the answer.
func (l *Lof) VaultDetokenize(ctx context.Context, token, reason string) (JSON, error) {
	if token == "" || reason == "" {
		return nil, errors.New("linearjeph: token and reason are required")
	}
	return l.write(ctx, "POST", "/vault/detokenize", JSON{"token": token, "reason": reason}, "")
}

// VaultDelete crypto-erases a token.
func (l *Lof) VaultDelete(ctx context.Context, token string) (JSON, error) {
	s, err := lofSeg(token, "token")
	if err != nil {
		return nil, err
	}
	return l.write(ctx, "DELETE", "/vault/"+s, nil, "")
}

// VaultStats returns counts by kind and the last key rotation.
func (l *Lof) VaultStats(ctx context.Context) (JSON, error) { return l.get(ctx, "/vault/stats", nil) }

// ---- audit log (§D) ------------------------------------------------------------------------------------------------

// AuditAppend appends an event {actor, action, target, data?, at?} and returns {seq, hash, prev_hash}.
func (l *Lof) AuditAppend(ctx context.Context, event JSON) (JSON, error) {
	for _, k := range []string{"actor", "action", "target"} {
		if Str(event, k) == "" {
			return nil, errors.New("linearjeph: audit event needs " + k)
		}
	}
	return l.write(ctx, "POST", "/audit/events", event, "")
}

// AuditEvents lists events from fromSeq (0 = start).
func (l *Lof) AuditEvents(ctx context.Context, fromSeq int, limit int) (JSON, error) {
	q := Query{}
	setInt(q, "from_seq", fromSeq)
	setInt(q, "limit", limit)
	return l.get(ctx, "/audit/events", q)
}

// AuditVerify asks the server to verify its chain: {ok, head_seq, head_hash, first_bad_seq}. Use VerifyChain to check
// an export yourself without trusting that answer.
func (l *Lof) AuditVerify(ctx context.Context) (JSON, error) { return l.get(ctx, "/audit/verify", nil) }

// AuditExport returns the raw JSON-lines export from fromSeq.
func (l *Lof) AuditExport(ctx context.Context, fromSeq int) ([]byte, error) {
	q := Query{}
	setInt(q, "from_seq", fromSeq)
	return l.c.Download(ctx, lofBase+"/audit/export", q)
}

// VerifyChain recomputes audit events locally (CONTRACT-v2 §D); see lof.VerifyChain. events are the decoded
// "results" of AuditEvents or the lines of AuditExport.
func (l *Lof) VerifyChain(events []JSON) lof.ChainResult {
	evs := make([]map[string]any, len(events))
	for i, e := range events {
		evs[i] = e
	}
	return lof.VerifyChain(evs)
}

// VerifyChain recomputes audit events locally; see lof.VerifyChain.
func VerifyChain(events []JSON) lof.ChainResult {
	evs := make([]map[string]any, len(events))
	for i, e := range events {
		evs[i] = e
	}
	return lof.VerifyChain(evs)
}

// ---- rules (§E) ----------------------------------------------------------------------------------------------------

// Rules lists custom rules.
func (l *Lof) Rules(ctx context.Context) (JSON, error) { return l.get(ctx, "/rules", nil) }

// RuleCreate creates a rule {name, when (JSONLogic), then: {decision?, signal?}, enabled}.
func (l *Lof) RuleCreate(ctx context.Context, rule JSON) (JSON, error) {
	return l.write(ctx, "POST", "/rules", rule, "")
}

// RuleUpdate replaces a rule.
func (l *Lof) RuleUpdate(ctx context.Context, id string, rule JSON) (JSON, error) {
	s, err := lofSeg(id, "rule id")
	if err != nil {
		return nil, err
	}
	return l.write(ctx, "PUT", "/rules/"+s, rule, "")
}

// RuleDelete deletes a rule.
func (l *Lof) RuleDelete(ctx context.Context, id string) (JSON, error) {
	s, err := lofSeg(id, "rule id")
	if err != nil {
		return nil, err
	}
	return l.write(ctx, "DELETE", "/rules/"+s, nil, "")
}

// RuleTest previews the decision of a rule against a sample assess request without saving anything.
func (l *Lof) RuleTest(ctx context.Context, rule, request JSON) (JSON, error) {
	return l.write(ctx, "POST", "/rules/test", JSON{"rule": rule, "request": request}, "")
}

// ---- bot defense (§H) ----------------------------------------------------------------------------------------------

// BotClassify scores a request without a challenge: body is {ip, user_agent, headers, signals?, path?, account_ref?,
// login_failed?}. The answer is {verdict, bot_score, reasons, prism?}. One attempt, no retry: it is on your request path.
func (l *Lof) BotClassify(ctx context.Context, req JSON) (JSON, error) {
	return l.once(ctx, "POST", "/bot/classify", req)
}

// BotVerify checks the LOF Challenge pass token a browser sent: {valid, bot_score, verdict, reasons}. A token is single
// use. One attempt, no retry.
func (l *Lof) BotVerify(ctx context.Context, token, ip, userAgent string) (JSON, error) {
	if token == "" {
		return nil, errors.New("linearjeph: token is required")
	}
	body := JSON{"token": token}
	setIfJSON(body, "ip", ip)
	setIfJSON(body, "user_agent", userAgent)
	return l.once(ctx, "POST", "/bot/verify", body)
}

// BotOverview returns verdict counts, top attacking prefixes and rotation alerts.
func (l *Lof) BotOverview(ctx context.Context) (JSON, error) { return l.get(ctx, "/bot/overview", nil) }

// ---- policy bundle, events, bans (§O, §P) --------------------------------------------------------------------------

// BundleKeyCreate creates the per-organization bundle key. The key is returned once ("lofbk_..."): store it in your
// secret manager, never in source.
func (l *Lof) BundleKeyCreate(ctx context.Context) (JSON, error) {
	return l.write(ctx, "POST", "/net/bundle-key", JSON{}, "")
}

// PolicyBundle downloads the signed policy bundle with If-None-Match. When the server answers 304 it returns
// notModified true and no body. Verify the body with lof.ParseBundle (or use BundleFetcher with a lof.BundleClient).
func (l *Lof) PolicyBundle(ctx context.Context, etag string) (body []byte, newETag string, notModified bool, err error) {
	hdr := map[string]string{}
	if etag != "" {
		hdr["If-None-Match"] = etag
	}
	data, h, status, err := l.c.doFull(ctx, "GET", lofBase+"/net/policy-bundle", nil, nil, hdr)
	if err != nil {
		var ae *ApiError
		if errors.As(err, &ae) && ae.Status == http.StatusNotModified {
			return nil, etag, true, nil
		}
		return nil, "", false, err
	}
	if status == http.StatusNotModified {
		return nil, etag, true, nil
	}
	return data, h.Get("ETag"), false, nil
}

// BundleFetcher adapts PolicyBundle to lof.BundleFetcher for a lof.BundleClient.
func (l *Lof) BundleFetcher() lof.BundleFetcher {
	return func(ctx context.Context, etag string) ([]byte, string, bool, error) {
		return l.PolicyBundle(ctx, etag)
	}
}

// NetEvents reports a batch of request events {ip, path, status, ua, at} for probe and scan detection.
func (l *Lof) NetEvents(ctx context.Context, events []JSON) (JSON, error) {
	if len(events) == 0 {
		return JSON{}, nil
	}
	return l.once(ctx, "POST", "/net/events", JSON{"events": events})
}

// NetBlocks lists active automatic blocks.
func (l *Lof) NetBlocks(ctx context.Context) (JSON, error) { return l.get(ctx, "/net/blocks", nil) }

// NetBlockLift lifts an automatic block early.
func (l *Lof) NetBlockLift(ctx context.Context, id string) (JSON, error) {
	s, err := lofSeg(id, "block id")
	if err != nil {
		return nil, err
	}
	return l.write(ctx, "DELETE", "/net/blocks/"+s, nil, "")
}

// Bans lists the ban center.
func (l *Lof) Bans(ctx context.Context) (JSON, error) { return l.get(ctx, "/net/bans", nil) }

// BanCreate adds a ban {kind, value, action, reason, expires_at?, route_ids?}.
func (l *Lof) BanCreate(ctx context.Context, ban JSON) (JSON, error) {
	return l.write(ctx, "POST", "/net/bans", ban, "")
}

// BanDelete removes a ban.
func (l *Lof) BanDelete(ctx context.Context, id string) (JSON, error) {
	s, err := lofSeg(id, "ban id")
	if err != nil {
		return nil, err
	}
	return l.write(ctx, "DELETE", "/net/bans/"+s, nil, "")
}

// Routes lists the per-endpoint firewall routes.
func (l *Lof) Routes(ctx context.Context) (JSON, error) { return l.get(ctx, "/net/routes", nil) }

// RouteCreate adds a route {pattern, methods, rules}.
func (l *Lof) RouteCreate(ctx context.Context, route JSON) (JSON, error) {
	return l.write(ctx, "POST", "/net/routes", route, "")
}

// RouteUpdate replaces a route.
func (l *Lof) RouteUpdate(ctx context.Context, id string, route JSON) (JSON, error) {
	s, err := lofSeg(id, "route id")
	if err != nil {
		return nil, err
	}
	return l.write(ctx, "PUT", "/net/routes/"+s, route, "")
}

// RouteDelete removes a route.
func (l *Lof) RouteDelete(ctx context.Context, id string) (JSON, error) {
	s, err := lofSeg(id, "route id")
	if err != nil {
		return nil, err
	}
	return l.write(ctx, "DELETE", "/net/routes/"+s, nil, "")
}

// ---- AI firewall (§N) ----------------------------------------------------------------------------------------------

// AIInspect checks text going into or coming out of an LLM feature: direction is input or output. The answer is
// {verdict: allow|flag|block, score, findings}.
func (l *Lof) AIInspect(ctx context.Context, direction, text string, info JSON) (JSON, error) {
	if direction != "input" && direction != "output" {
		return nil, errors.New("linearjeph: direction must be input or output")
	}
	body := JSON{"direction": direction, "text": text}
	if info != nil {
		body["context"] = info
	}
	return l.write(ctx, "POST", "/ai/inspect", body, "")
}

// AIToolGuard checks a tool call an AI agent wants to make: {tool, args, user_ref, policy?}.
func (l *Lof) AIToolGuard(ctx context.Context, call JSON) (JSON, error) {
	return l.write(ctx, "POST", "/ai/tool-guard", call, "")
}
