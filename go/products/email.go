package products

import (
	"context"
	"encoding/base64"
	"mime"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
)

const emailBase = "/api/v1/email"

// SendRejectedCodes are the error codes of a send the service refused (as opposed to a broken call).
var SendRejectedCodes = map[string]bool{
	"invalid": true, "domain_not_verified": true, "not_subscribed": true, "limit_reached": true,
	"insufficient_credit": true, "rate_limited": true, "suspended": true, "sending_disabled": true,
}

// Email is the email namespace: send from your verified domains, manage domains, read messages and usage.
// The API key needs the "email" scope.
type Email struct {
	c        *Client
	Domains  *EmailDomains
	Messages *EmailMessages
}

func newEmail(c *Client) *Email {
	return &Email{c: c, Domains: &EmailDomains{c}, Messages: &EmailMessages{c}}
}

// Attachment is one file of a message. Content is base64.
type Attachment struct {
	Filename    string `json:"filename"`
	Content     string `json:"content"`
	ContentType string `json:"content_type,omitempty"`
}

// AttachmentFromBytes base64-encodes raw bytes.
func AttachmentFromBytes(filename string, data []byte) Attachment {
	return Attachment{Filename: filename, Content: base64.StdEncoding.EncodeToString(data), ContentType: mime.TypeByExtension(filepath.Ext(filename))}
}

// AttachmentFromFile reads a file and base64-encodes it.
func AttachmentFromFile(path string) (Attachment, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Attachment{}, err
	}
	return AttachmentFromBytes(filepath.Base(path), b), nil
}

// Tag is a name/value label stored with the message.
type Tag struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Message is the input of Email.Send. From, To, Subject and one of HTML or Text are required.
type Message struct {
	From           string // "addr@domain" or "Name <addr@domain>"; the domain must be verified
	To, Cc, Bcc    []string
	ReplyTo        string
	Subject        string
	HTML, Text     string
	Headers        map[string]string
	Tags           []Tag
	Attachments    []Attachment
	IdempotencyKey string // sent as the Idempotency-Key header: a retry with the same key never sends twice
}

// Send sends one message. The answer is {"id", "status"}.
func (e *Email) Send(ctx context.Context, m Message) (JSON, error) {
	body := JSON{"from": m.From, "to": m.To, "subject": m.Subject}
	if len(m.Cc) > 0 {
		body["cc"] = m.Cc
	}
	if len(m.Bcc) > 0 {
		body["bcc"] = m.Bcc
	}
	if m.ReplyTo != "" {
		body["reply_to"] = m.ReplyTo
	}
	if m.HTML != "" {
		body["html"] = m.HTML
	}
	if m.Text != "" {
		body["text"] = m.Text
	}
	if len(m.Headers) > 0 {
		body["headers"] = m.Headers
	}
	if len(m.Tags) > 0 {
		body["tags"] = m.Tags
	}
	if len(m.Attachments) > 0 {
		body["attachments"] = m.Attachments
	}
	return e.c.RequestWithHeaders(ctx, "POST", emailBase+"/send", body, nil, map[string]string{"Idempotency-Key": m.IdempotencyKey})
}

// Usage returns the plan, emails and domains used, and whether the account is suspended.
func (e *Email) Usage(ctx context.Context) (JSON, error) {
	return e.c.get(ctx, emailBase+"/usage", nil)
}

// EmailDomains manages sending domains. Ids are the values of the "id" field.
type EmailDomains struct{ c *Client }

func (d *EmailDomains) List(ctx context.Context) (JSON, error) {
	return d.c.get(ctx, emailBase+"/domains", nil)
}

// Create adds a domain; the answer lists the DNS records to publish.
func (d *EmailDomains) Create(ctx context.Context, name string) (JSON, error) {
	return d.c.post(ctx, emailBase+"/domains", JSON{"name": name})
}
func (d *EmailDomains) Get(ctx context.Context, id string) (JSON, error) {
	return d.c.get(ctx, emailBase+"/domains/"+url.PathEscape(id), nil)
}
func (d *EmailDomains) Verify(ctx context.Context, id string) (JSON, error) {
	return d.c.post(ctx, emailBase+"/domains/"+url.PathEscape(id)+"/verify", nil)
}

// AutoDNS publishes the records for a domain that is in one of your LINEARJEPH DNS zones.
func (d *EmailDomains) AutoDNS(ctx context.Context, id string) (JSON, error) {
	return d.c.post(ctx, emailBase+"/domains/"+url.PathEscape(id)+"/auto-dns", nil)
}
func (d *EmailDomains) Delete(ctx context.Context, id string) (JSON, error) {
	return d.c.Request(ctx, "DELETE", emailBase+"/domains/"+url.PathEscape(id), nil, nil)
}

// EmailMessages reads sent messages (bodies are not stored).
type EmailMessages struct{ c *Client }

// List filters by status ("" for all); limit and offset are skipped when zero.
func (m *EmailMessages) List(ctx context.Context, status string, limit, offset int) (JSON, error) {
	q := Query{}
	if status != "" {
		q["status"] = status
	}
	if limit > 0 {
		q["limit"] = strconv.Itoa(limit)
	}
	if offset > 0 {
		q["offset"] = strconv.Itoa(offset)
	}
	return m.c.get(ctx, emailBase+"/messages", q)
}
func (m *EmailMessages) Get(ctx context.Context, id string) (JSON, error) {
	return m.c.get(ctx, emailBase+"/messages/"+url.PathEscape(id), nil)
}
