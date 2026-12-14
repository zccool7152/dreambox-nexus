<?php
declare(strict_types=1);

namespace Nexus\Assets\Providers;

/**
 * Contract for Zero-Dependency External Storage Adapters
 *
 * Every adapter accepts a normalized connection array plus decrypted credentials
 * and never logs or returns raw secrets.
 */
interface ExternalStorageAdapterInterface
{
    public function getProviderKey(): string;

    /**
     * Test connectivity and credentials.
     *
     * @param array<string, mixed> $connection
     * @param array<string, mixed> $credentials
     * @return array{ok: bool, latency_ms: int, message: string, quota?: array<string, mixed>}
     */
    public function verify(array $connection, array $credentials): array;

    /**
     * Upload raw bytes (already AES-256-GCM encrypted when Zero-Knowledge mode is active).
     *
     * @param array<string, mixed> $connection
     * @param array<string, mixed> $credentials
     * @return array{remote_key: string, etag?: string|null, size_bytes: int}
     */
    public function putObject(
        array $connection,
        array $credentials,
        string $remoteKey,
        string $bytes,
        string $contentType = 'application/octet-stream'
    ): array;

    /**
     * Download raw bytes of a remote object.
     *
     * @param array<string, mixed> $connection
     * @param array<string, mixed> $credentials
     */
    public function getObject(array $connection, array $credentials, string $remoteKey): string;

    /**
     * Delete a remote object.
     *
     * @param array<string, mixed> $connection
     * @param array<string, mixed> $credentials
     */
    public function deleteObject(array $connection, array $credentials, string $remoteKey): bool;

    /**
     * Browse objects/files under an optional prefix/folder.
     *
     * @param array<string, mixed> $connection
     * @param array<string, mixed> $credentials
     * @return array<int, array{remote_key: string, name: string, size_bytes: int, mime_type: string, is_dir: bool, modified_at: ?string}>
     */
    public function listObjects(array $connection, array $credentials, string $prefix = '', int $limit = 100): array;
}
