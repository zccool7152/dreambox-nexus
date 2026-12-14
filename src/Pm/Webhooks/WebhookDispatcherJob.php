<?php
declare(strict_types=1);

namespace Nexus\Pm\Webhooks;

use InvalidArgumentException;
use Nexus\Core\HttpClient;
use Nexus\Pm\AutomationRepository;
use Nexus\Queue\JobInterface;
use Throwable;

/**
 * SSRF-Safe Outbound Webhook Dispatcher with HMAC-SHA256 Signatures
 */
class WebhookDispatcherJob implements JobInterface
{
    private AutomationRepository $repo;
    private HttpClient $httpClient;
    /** @var callable|null */
    private $transport;

    public function __construct(
        ?AutomationRepository $repo = null,
        ?HttpClient $httpClient = null,
        ?callable $transport = null
    ) {
        $this->repo = $repo ?? new AutomationRepository();
        $this->httpClient = $httpClient ?? new HttpClient(8, 3, false);
        $this->transport = $transport;
    }

    /**
     * Queue worker entrypoint.
     *
     * @param array<string, mixed> $data
     */
    public function handle(array $data): void
    {
        $webhookId = (string)($data['webhook_id'] ?? '');
        $eventType = (string)($data['event_type'] ?? 'webhook.event');
        $payload = is_array($data['payload'] ?? null) ? $data['payload'] : [];

        $webhook = $this->repo->findWebhookById($webhookId);
        if ($webhook === null || empty($webhook['is_active'])) {
            return;
        }
        if (!self::matchesEvent($webhook, $eventType)) {
            return;
        }
        $this->deliver($webhook, $eventType, $payload, 3);
    }

    /**
     * Check whether a webhook subscription matches the given event type.
     *
     * @param array<string, mixed> $webhook
     */
    public static function matchesEvent(array $webhook, string $eventType): bool
    {
        if ($eventType === 'webhook.ping') {
            return true;
        }
        $events = (array)($webhook['events'] ?? ['*']);
        return in_array('*', $events, true) || in_array($eventType, $events, true);
    }

    /**
     * Sign payload using Stripe-style timestamped HMAC-SHA256 (`t=<unix>,v1=<hex>`).
     */
    public static function signPayload(string $payloadJson, string $secret, ?int $timestamp = null): string
    {
        $ts = $timestamp ?? time();
        $mac = hash_hmac('sha256', "{$ts}.{$payloadJson}", $secret);
        return "t={$ts},v1={$mac}";
    }

    /**
     * Verify an X-Nexus-Signature header with constant-time comparison and replay window guard.
     */
    public static function verifySignature(string $payloadJson, string $signatureHeader, string $secret, int $toleranceSeconds = 300): bool
    {
        $parts = [];
        foreach (explode(',', $signatureHeader) as $segment) {
            $kv = explode('=', trim($segment), 2);
            if (count($kv) === 2) {
                $parts[trim($kv[0])] = trim($kv[1]);
            }
        }
        if (empty($parts['t']) || empty($parts['v1']) || !ctype_digit($parts['t'])) {
            return false;
        }
        $ts = (int)$parts['t'];
        if (abs(time() - $ts) > $toleranceSeconds) {
            return false;
        }
        $expected = hash_hmac('sha256', "{$ts}.{$payloadJson}", $secret);
        return hash_equals($expected, $parts['v1']);
    }

    /**
     * Deliver a signed webhook event with strict SSRF validation and delivery logging.
     *
     * @param array<string, mixed> $webhook
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function deliver(array $webhook, string $eventType, array $payload, int $maxAttempts = 1): array
    {
        $maxAttempts = max(1, min(5, $maxAttempts));
        $url = (string)($webhook['target_url'] ?? '');
        $secret = (string)($webhook['signing_secret'] ?? '');
        if (str_starts_with($secret, AutomationRepository::SECRET_ENC_PREFIX)) {
            $secret = $this->repo->decryptSigningSecret($secret);
        }
        $bodyArr = [
            'event' => $eventType,
            'project_id' => (string)$webhook['project_id'],
            'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
            'data' => $payload,
        ];
        $payloadJson = (string)json_encode($bodyArr, JSON_UNESCAPED_SLASHES);
        $sigHeader = self::signPayload($payloadJson, $secret);
        $headers = [
            'Content-Type' => 'application/json',
            'X-Nexus-Event' => $eventType,
            'X-Nexus-Signature' => $sigHeader,
        ];

        $start = microtime(true);

        // Enforce SSRF protection before any outbound call (blocks loopback, RFC1918, metadata IPs)
        try {
            $this->httpClient->assertSsrfSafeUrl($url);
        } catch (Throwable $e) {
            return $this->repo->recordDelivery([
                'webhook_id' => (string)$webhook['id'],
                'project_id' => (string)$webhook['project_id'],
                'event_type' => $eventType,
                'payload_json' => $payloadJson,
                'signature_header' => $sigHeader,
                'http_status' => null,
                'response_excerpt' => 'SSRF Blocked: ' . $e->getMessage(),
                'status' => 'blocked_ssrf',
                'attempt' => 1,
                'duration_ms' => (int)round((microtime(true) - $start) * 1000),
            ]);
        }

        $lastHttpCode = null;
        $lastExcerpt = '';
        $attemptsRun = 0;

        for ($attempt = 1; $attempt <= $maxAttempts; $attempt++) {
            $attemptsRun = $attempt;
            try {
                if ($this->transport !== null) {
                    $res = ($this->transport)($url, $payloadJson, $headers);
                } else {
                    $res = $this->httpClient->post($url, $payloadJson, $headers);
                }
                $lastHttpCode = (int)($res['status'] ?? 0);
                $lastExcerpt = (string)($res['body'] ?? '');
                if ($lastHttpCode >= 200 && $lastHttpCode < 300) {
                    return $this->repo->recordDelivery([
                        'webhook_id' => (string)$webhook['id'],
                        'project_id' => (string)$webhook['project_id'],
                        'event_type' => $eventType,
                        'payload_json' => $payloadJson,
                        'signature_header' => $sigHeader,
                        'http_status' => $lastHttpCode,
                        'response_excerpt' => $lastExcerpt,
                        'status' => 'delivered',
                        'attempt' => $attempt,
                        'duration_ms' => (int)round((microtime(true) - $start) * 1000),
                    ]);
                }
                // Do not retry non-transient 4xx client errors (except 429 Too Many Requests)
                if ($lastHttpCode >= 400 && $lastHttpCode < 500 && $lastHttpCode !== 429) {
                    break;
                }
            } catch (Throwable $e) {
                $lastHttpCode = null;
                $lastExcerpt = $e->getMessage();
            }
        }

        return $this->repo->recordDelivery([
            'webhook_id' => (string)$webhook['id'],
            'project_id' => (string)$webhook['project_id'],
            'event_type' => $eventType,
            'payload_json' => $payloadJson,
            'signature_header' => $sigHeader,
            'http_status' => $lastHttpCode,
            'response_excerpt' => $lastExcerpt,
            'status' => 'failed',
            'attempt' => max(1, $attemptsRun),
            'duration_ms' => (int)round((microtime(true) - $start) * 1000),
        ]);
    }

    /**
     * Validate a webhook URL upfront at registration time.
     */
    public function validateTargetUrl(string $url): void
    {
        if (trim($url) === '') {
            throw new InvalidArgumentException('Webhook target_url is required.', 422);
        }
        $this->httpClient->assertSsrfSafeUrl($url);
    }
}
