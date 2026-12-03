<?php
declare(strict_types=1);

namespace LinearJeph\Products;

/**
 * email: send from your verified domains, manage domains, read messages and usage. The API key needs the `email` scope.
 *
 *   $lj->email->send(['from' => 'Acme <hello@acme.com>', 'to' => 'you@example.com', 'subject' => 'Welcome', 'html' => '<p>Hi</p>',
 *                     'attachments' => ['/path/invoice.pdf'], 'idempotency_key' => 'order-42']);
 */
final class Email
{
    private const BASE = '/api/v1/email';

    /** Error codes of a send the service refused (as opposed to a broken call). */
    public const REJECTED_CODES = ['invalid', 'domain_not_verified', 'not_subscribed', 'limit_reached', 'insufficient_credit',
        'rate_limited', 'suspended', 'sending_disabled'];

    public readonly EmailDomains $domains;
    public readonly EmailMessages $messages;

    public function __construct(private readonly Client $c)
    {
        $this->domains = new EmailDomains($c);
        $this->messages = new EmailMessages($c);
    }

    /**
     * Sends one message. Keys: from, to, subject, html and/or text, cc, bcc, reply_to, headers, tags ([['name'=>..,'value'=>..]]),
     * attachments, idempotency_key (sent as the Idempotency-Key header). `to`, `cc` and `bcc` take an address or a list.
     * Attachments are file paths, ['path' => ...], ['filename' => ..., 'data' => raw bytes] (encoded here) or
     * ['filename' => ..., 'content' => base64]. Returns ['id' => ..., 'status' => ...].
     *
     * @param array<string,mixed> $message
     * @return array<string,mixed>
     * @throws ApiError
     */
    public function send(array $message): array
    {
        $body = ['from' => $message['from'] ?? null, 'to' => $message['to'] ?? null, 'subject' => $message['subject'] ?? null];
        foreach (['cc', 'bcc', 'reply_to', 'html', 'text', 'headers', 'tags'] as $k) {
            if (!empty($message[$k])) {
                $body[$k] = $message[$k];
            }
        }
        if (!empty($message['attachments'])) {
            $body['attachments'] = array_map([self::class, 'encodeAttachment'], array_values($message['attachments']));
        }
        $key = (string) ($message['idempotency_key'] ?? '');
        return $this->c->request('POST', self::BASE . '/send', $body, null, $key !== '' ? ['Idempotency-Key' => $key] : null);
    }

    /** Plan, emails and domains used, and whether the account is suspended. @return array<string,mixed> */
    public function usage(): array
    {
        return $this->c->get(self::BASE . '/usage');
    }

    /** Reads a file into an attachment array. @return array{filename:string,content:string,content_type?:string} */
    public static function attachmentFromFile(string $path, ?string $filename = null, ?string $contentType = null): array
    {
        $data = @file_get_contents($path);
        if ($data === false) {
            throw new \InvalidArgumentException("cannot read attachment: $path");
        }
        return self::attachmentFromBytes($filename ?? basename($path), $data, $contentType);
    }

    /** Base64-encodes raw bytes into an attachment array. @return array{filename:string,content:string,content_type?:string} */
    public static function attachmentFromBytes(string $filename, string $bytes, ?string $contentType = null): array
    {
        $out = ['filename' => $filename, 'content' => base64_encode($bytes)];
        if ($contentType !== null && $contentType !== '') {
            $out['content_type'] = $contentType;
        }
        return $out;
    }

    /** @param string|array<string,mixed> $a @return array<string,mixed> @internal */
    public static function encodeAttachment(string|array $a): array
    {
        if (is_string($a)) {
            return self::attachmentFromFile($a);
        }
        if (isset($a['path']) && !isset($a['content']) && !isset($a['data'])) {
            return self::attachmentFromFile((string) $a['path'], $a['filename'] ?? null, $a['content_type'] ?? null);
        }
        if (isset($a['data'])) {
            return self::attachmentFromBytes((string) ($a['filename'] ?? ''), (string) $a['data'], $a['content_type'] ?? null);
        }
        if (isset($a['filename'], $a['content'])) {
            return array_intersect_key($a, ['filename' => 1, 'content' => 1, 'content_type' => 1]);
        }
        throw new \InvalidArgumentException('attachment needs a file path, or filename with data or content');
    }
}
