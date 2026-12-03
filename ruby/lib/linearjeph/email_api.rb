# frozen_string_literal: true

require "base64"
require "erb"

module Linearjeph
  # email: send from your verified domains, manage domains, read messages and usage. The API key needs the `email` scope.
  #
  #   lj.email.send(from: "Acme <hello@acme.com>", to: "you@example.com", subject: "Welcome", html: "<p>Hi</p>",
  #                 attachments: ["invoice.pdf"], idempotency_key: "order-42")
  class EmailApi
    BASE = "/api/v1/email"
    # Error codes of a send the service refused (as opposed to a broken call).
    REJECTED_CODES = %w[invalid domain_not_verified not_subscribed limit_reached insufficient_credit rate_limited
                        suspended sending_disabled].freeze

    attr_reader :domains, :messages

    def initialize(client)
      @c = client
      @domains = EmailDomains.new(client)
      @messages = EmailMessages.new(client)
    end

    # Sends one message. Keys: from, to, subject, html and/or text, cc, bcc, reply_to, headers, tags ([{name:, value:}]),
    # attachments, idempotency_key (sent as the Idempotency-Key header). to/cc/bcc take an address or an Array.
    # Attachments are file paths, {path:}, {filename:, data: raw_bytes} (encoded here) or {filename:, content: base64}.
    # Returns {"id" => ..., "status" => ...}. (Overrides Object#send on purpose; also available as #deliver.)
    def send(from:, to:, subject:, html: nil, text: nil, cc: nil, bcc: nil, reply_to: nil, headers: nil, tags: nil,
             attachments: nil, idempotency_key: nil)
      body = { "from" => from, "to" => to, "subject" => subject }
      { "cc" => cc, "bcc" => bcc, "reply_to" => reply_to, "html" => html, "text" => text, "headers" => headers,
        "tags" => tags }.each { |k, v| body[k] = v unless v.nil? || v.empty? }
      body["attachments"] = Array(attachments).map { |a| self.class.attachment(a) } unless attachments.nil? || attachments.empty?
      @c.request("POST", "#{BASE}/send", body, nil, { "Idempotency-Key" => idempotency_key })
    end
    alias deliver send

    # Plan, emails and domains used, and whether the account is suspended.
    def usage = @c.get("#{BASE}/usage")

    # Builds an attachment Hash {"filename", "content" (base64), "content_type"?} from a file path, a Hash or raw bytes + filename.
    def self.attachment(source, filename = nil, content_type = nil)
      if source.is_a?(Hash)
        h = source.transform_keys(&:to_s)
        if h["path"] && !h.key?("content") && !h.key?("data")
          file = attachment(h["path"])
          file["filename"] = h["filename"] if h["filename"]
          file["content_type"] = h["content_type"] if h["content_type"]
          return file
        end
        return attachment(h["data"].to_s, h["filename"], h["content_type"]) if h.key?("data")
        return h.slice("filename", "content", "content_type") if h["filename"] && h["content"]

        raise ArgumentError, "attachment needs a file path, or filename with data or content"
      end
      path = filename ? nil : source.to_s
      if path
        raise ArgumentError, "cannot read attachment: #{path}" unless File.file?(path)

        data = File.binread(path)
        filename = File.basename(path)
      else
        data = source.to_s
      end
      out = { "filename" => filename, "content" => Base64.strict_encode64(data) }
      out["content_type"] = content_type if content_type && !content_type.empty?
      out
    end
  end

  # Sending domains.
  class EmailDomains
    BASE = "#{EmailApi::BASE}/domains".freeze

    def initialize(client) = @c = client

    def list = @c.get(BASE)
    # Adds a domain; the answer lists the DNS records to publish.
    def create(name) = @c.post(BASE, "name" => name)
    def get(id) = @c.get(path(id))
    def verify(id) = @c.post("#{path(id)}/verify")
    # Publishes the records for a domain that is in one of your LINEARJEPH DNS zones.
    def auto_dns(id) = @c.post("#{path(id)}/auto-dns")
    def delete(id) = @c.request("DELETE", path(id))

    private

    def path(id) = "#{BASE}/#{ERB::Util.url_encode(id.to_s)}"
  end

  # Sent messages (bodies are not stored).
  class EmailMessages
    BASE = "#{EmailApi::BASE}/messages".freeze

    def initialize(client) = @c = client

    def list(status: nil, limit: nil, offset: nil) = @c.get(BASE, { "status" => status, "limit" => limit, "offset" => offset })
    def get(id) = @c.get("#{BASE}/#{ERB::Util.url_encode(id.to_s)}")
  end
end
