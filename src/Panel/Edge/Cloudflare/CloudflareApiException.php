<?php
declare(strict_types=1);

namespace Nexus\Panel\Edge\Cloudflare;

use RuntimeException;

/**
 * Typed Exception for Cloudflare v4 REST API Errors (Token-Safe / Scrubbed)
 */
class CloudflareApiException extends RuntimeException
{
    private int $httpStatus;
    /** @var list<array<string, mixed>> */
    private array $cfErrors;
    private ?string $rayId;
    private bool $retryable;

    /**
     * @param list<array<string, mixed>> $cfErrors
     */
    public function __construct(
        string $message,
        int $httpStatus = 0,
        array $cfErrors = [],
        ?string $rayId = null,
        bool $retryable = false,
        int $code = 0
    ) {
        parent::__construct($message, $code !== 0 ? $code : $httpStatus);
        $this->httpStatus = $httpStatus;
        $this->cfErrors = $cfErrors;
        $this->rayId = $rayId;
        $this->retryable = $retryable;
    }

    public function getHttpStatus(): int
    {
        return $this->httpStatus;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function getCfErrors(): array
    {
        return $this->cfErrors;
    }

    public function getRayId(): ?string
    {
        return $this->rayId;
    }

    public function isRetryable(): bool
    {
        return $this->retryable;
    }

    /**
     * @return array<string, mixed>
     */
    public function toPublicArray(): array
    {
        return [
            'message' => $this->getMessage(),
            'http_status' => $this->httpStatus,
            'ray_id' => $this->rayId,
            'retryable' => $this->retryable,
            'errors' => $this->cfErrors,
        ];
    }
}
