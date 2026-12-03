

## Email Service

Send transactional email from your own verified domains (paid product, API key scope `email`).

```php
$dom = $lj->email->domains->create('acme.com');  // publish $dom['records'] in DNS, or $lj->email->domains->autoDns($dom['id'])
$lj->email->domains->verify($dom['id']);
$lj->email->send([
    'from' => 'Acme <hello@acme.com>', 'to' => 'you@example.com', 'subject' => 'Welcome', 'html' => '<p>Hi</p>',
    'attachments' => ['/path/invoice.pdf'],      // file paths are base64 encoded for you
    'idempotency_key' => 'order-42',             // a retry with the same key never sends twice
]);
print_r($lj->email->usage()['emails']);
```

A refused send throws `ApiError` (`domain_not_verified`, `limit_reached`, `insufficient_credit`, `rate_limited`, `suspended`, ...).
