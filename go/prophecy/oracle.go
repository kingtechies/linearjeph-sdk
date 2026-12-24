package prophecy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"
)

const (
	oraclePath      = "/api/v1/prophecy/sdk/oracle"
	oracleToolsPath = "/api/v1/prophecy/oracle/tools"
)

// OracleOptions are the optional settings of Oracle.
type OracleOptions struct {
	Save bool // keep the result in the project's history
	// IdempotencyKey lets the server recognise a repeated write. With Save (and for CreateDecision) a random one is made
	// for each call and reused on its retries; set your own to make your repeats safe too.
	IdempotencyKey string
	Traditions     []string // Ask only: the traditions it may suggest; none means business tools only
	Topic          string   // Ask only: a key from start.topics; the question may then be ""
}

func idempotencyKey(own string) (string, error) {
	if own == "" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		return hex.EncodeToString(b), nil
	}
	if len(own) > 200 {
		return "", errors.New("prophecy: IdempotencyKey must be 1 to 200 printable characters without spaces")
	}
	for _, r := range own {
		if r < 0x21 || r > 0x7e {
			return "", errors.New("prophecy: IdempotencyKey must be 1 to 200 printable characters without spaces")
		}
	}
	return own, nil
}

// Date is a calendar date, for tool fields that take a day ("2027-01-31"). A time.Time is sent as date and time.
type Date struct{ t time.Time }

// DateOf returns the calendar date of t in t's own time zone.
func DateOf(t time.Time) Date { return Date{t} }

// MarshalJSON writes the date as "2027-01-31".
func (d Date) MarshalJSON() ([]byte, error) { return []byte(`"` + d.t.Format("2006-01-02") + `"`), nil }

// OraclePlain explains a result in everyday words.
type OraclePlain struct {
	What  string `json:"what"`
	Means string `json:"means"`
	Next  string `json:"next"`
	Trust string `json:"trust"` // how far to rely on the result
	Words []struct {
		Term    string `json:"term"`
		Meaning string `json:"meaning"`
	} `json:"words"`
}

// OracleSection is one block of a result. The shape of Data depends on Kind.
type OracleSection struct {
	Title string `json:"title"`
	Kind  string `json:"kind"`
	Data  any    `json:"data"`
	Note  string `json:"note,omitempty"`
}

// OracleAction is a suggested next step.
type OracleAction struct {
	Do   string `json:"do"`
	Why  string `json:"why"`
	When string `json:"when,omitempty"`
}

// OracleSource is a cited source.
type OracleSource struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

// OracleResult is what every oracle tool returns.
type OracleResult struct {
	Tool       string          `json:"tool"`
	Title      string          `json:"title"`
	Basis      string          `json:"basis"` // evidence, framework or tradition
	Note       string          `json:"note"`
	Version    string          `json:"version"`
	Plain      *OraclePlain    `json:"plain,omitempty"` // nil when the server sends none
	Summary    string          `json:"summary"`
	Sections   []OracleSection `json:"sections"`
	Actions    []OracleAction  `json:"actions"`
	Sources    []OracleSource  `json:"sources"`
	Confidence string          `json:"confidence"`
	Limits     []string        `json:"limits"`
	Data       map[string]any  `json:"data"`
	Raw        map[string]any  `json:"-"` // the whole answer, including fields added after this SDK release
}

// OracleChoice is one allowed value of a choice parameter.
type OracleChoice struct {
	Value any    `json:"value"`
	Label string `json:"label"`
}

// OracleParam describes one input field of a tool.
type OracleParam struct {
	Name     string         `json:"name"`
	Kind     string         `json:"kind"`
	Label    string         `json:"label"`
	Required bool           `json:"required"`
	Default  any            `json:"default,omitempty"`
	Choices  []OracleChoice `json:"choices,omitempty"`
	Max      *float64       `json:"max,omitempty"`
	Min      *float64       `json:"min,omitempty"`
	Help     string         `json:"help,omitempty"`
	Fields   []OracleParam  `json:"fields,omitempty"`
}

// OracleTool describes one tool of the catalogue.
type OracleTool struct {
	Key     string         `json:"key"`
	Title   string         `json:"title"`
	Blurb   string         `json:"blurb"`
	Group   string         `json:"group"`
	Basis   string         `json:"basis"`
	Params  []OracleParam  `json:"params"`
	Example map[string]any `json:"example"`
}

// OracleGroup is a family of tools.
type OracleGroup struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

// OracleCatalogue lists every tool the server offers.
type OracleCatalogue struct {
	Version string        `json:"version"`
	Groups  []OracleGroup `json:"groups"`
	Tools   []OracleTool  `json:"tools"`
}

// APIError is returned by the oracle calls when the server refuses a request (400 bad input, 402 no entitlement,
// 429 too many requests). It never contains the key or your input.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("prophecy: HTTP %d", e.Status)
	}
	return fmt.Sprintf("prophecy: HTTP %d: %s", e.Status, e.Message)
}

func apiError(err error) error {
	var he *httpError
	if !errors.As(err, &he) {
		return err
	}
	out := &APIError{Status: he.status}
	var body map[string]any
	if json.Unmarshal(he.raw, &body) == nil {
		switch v := body["error"].(type) {
		case map[string]any:
			out.Code, _ = v["code"].(string)
			out.Message, _ = v["message"].(string)
		case string:
			out.Message = v
		}
		if out.Message == "" {
			out.Message, _ = body["message"].(string)
		}
		if out.Message == "" {
			out.Message, _ = body["detail"].(string)
		}
	}
	return out
}

// wireValue turns time.Time values inside maps and slices into the date and time format the server accepts.
func wireValue(v reflect.Value) any {
	if !v.IsValid() {
		return nil
	}
	switch x := v.Interface().(type) {
	case time.Time:
		return x.Format("2006-01-02T15:04:05-07:00")
	case *time.Time:
		if x == nil {
			return nil
		}
		return x.Format("2006-01-02T15:04:05-07:00")
	case json.Marshaler:
		return x
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return nil
		}
		return wireValue(v.Elem())
	case reflect.Map:
		if v.Type().Key().Kind() == reflect.String {
			out := make(map[string]any, v.Len())
			for it := v.MapRange(); it.Next(); {
				out[it.Key().String()] = wireValue(it.Value())
			}
			return out
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() != reflect.Uint8 {
			out := make([]any, v.Len())
			for i := range out {
				out[i] = wireValue(v.Index(i))
			}
			return out
		}
	}
	return v.Interface()
}

// Oracle runs one oracle tool (secret key, server side only). input is a map or a struct that encodes to a JSON
// object; nil means no fields. Tools added on the server later work here without a new SDK release.
func (c *Client) Oracle(ctx context.Context, tool string, input any, opts ...OracleOptions) (*OracleResult, error) {
	if c == nil {
		return nil, errors.New("prophecy: call Init first")
	}
	if c.o.SecretKey == "" {
		return nil, errors.New("prophecy: Options.SecretKey is required for this call")
	}
	wire := wireValue(reflect.ValueOf(input))
	if m, ok := wire.(map[string]any); wire == nil || ok && m == nil {
		wire = map[string]any{}
	}
	raw, err := json.Marshal(wire)
	if err != nil { // the encoder's message can quote a value, so it is not passed on
		return nil, errors.New("prophecy: input cannot be encoded as JSON")
	}
	body := map[string]any{"tool": tool, "input": json.RawMessage(raw)}
	var o OracleOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	key := "" // only a saved call is a write
	if o.Save {
		body["save"] = true
		if key, err = idempotencyKey(o.IdempotencyKey); err != nil {
			return nil, err
		}
	}
	_, data, err := c.do(ctx, "POST", oraclePath, body, true, key)
	if err != nil {
		return nil, apiError(err)
	}
	out := &OracleResult{}
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) || json.Unmarshal(data, out) != nil || json.Unmarshal(data, &out.Raw) != nil {
		return nil, errors.New("prophecy: invalid response from the server")
	}
	return out, nil
}

// Ask puts a question in everyday words. The answer suggests the tools to use, or asks what you mean.
// Give a question, or "" and OracleOptions.Topic.
func (c *Client) Ask(ctx context.Context, question string, opts ...OracleOptions) (*OracleResult, error) {
	input := map[string]any{}
	if question != "" {
		input["question"] = question
	}
	if len(opts) > 0 && opts[0].Topic != "" {
		input["topic"] = opts[0].Topic
	}
	if len(opts) > 0 && len(opts[0].Traditions) > 0 {
		input["traditions"] = opts[0].Traditions
	}
	return c.Oracle(ctx, "start.ask", input, opts...)
}

// OracleTools returns the public tool catalogue.
func (c *Client) OracleTools(ctx context.Context) (*OracleCatalogue, error) {
	if c == nil {
		return nil, errors.New("prophecy: call Init first")
	}
	_, data, err := c.do(ctx, "GET", oracleToolsPath, nil, false)
	if err != nil {
		return nil, apiError(err)
	}
	out := &OracleCatalogue{}
	if json.Unmarshal(data, out) != nil {
		return nil, errors.New("prophecy: invalid response from the server")
	}
	return out, nil
}

// Oracle, Ask and OracleTools on the package-level client.
func Oracle(ctx context.Context, tool string, input any, opts ...OracleOptions) (*OracleResult, error) {
	return def().Oracle(ctx, tool, input, opts...)
}

// Ask puts a question in everyday words using the package-level client.
func Ask(ctx context.Context, question string, opts ...OracleOptions) (*OracleResult, error) {
	return def().Ask(ctx, question, opts...)
}

// OracleTools returns the tool catalogue using the package-level client.
func OracleTools(ctx context.Context) (*OracleCatalogue, error) { return def().OracleTools(ctx) }
