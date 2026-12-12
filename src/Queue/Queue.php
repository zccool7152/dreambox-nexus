<?php
declare(strict_types=1);

namespace Nexus\Queue;

use Nexus\Database\Database;
use RuntimeException;

/**
 * MariaDB Concurrency-Safe Queue Engine
 */
class Queue
{
    private Database $db;
    private string $defaultQueue;

    public function __construct(Database $db, string $defaultQueue = 'default')
    {
        $this->db = $db;
        $this->defaultQueue = $defaultQueue;
    }

    public function push(string $jobClass, array $data = [], int $delaySeconds = 0, ?string $queue = null): string
    {
        if (!class_exists($jobClass) || !is_subclass_of($jobClass, JobInterface::class)) {
            throw new \InvalidArgumentException("Job class '{$jobClass}' must exist and implement " . JobInterface::class . '.');
        }

        $targetQueue = $queue ?? $this->defaultQueue;
        $now = time();
        $availableAt = $now + max(0, $delaySeconds);

        $payload = json_encode([
            'job' => $jobClass,
            'data' => $data,
            'pushed_at' => $now,
        ], JSON_THROW_ON_ERROR);

        if ($this->db->getDriver() === 'mongodb') {
            $id = bin2hex(random_bytes(8));
            $this->db->mongoInsert('queue_jobs', [
                'id' => $id,
                'queue' => $targetQueue,
                'payload' => $payload,
                'attempts' => 0,
                'reserved_at' => null,
                'available_at' => $availableAt,
                'created_at' => $now,
            ]);
            return $id;
        }

        $sql = "INSERT INTO queue_jobs (queue, payload, attempts, available_at, created_at)
                VALUES (?, ?, 0, ?, ?)";

        $this->db->execute($sql, [$targetQueue, $payload, $availableAt, $now]);
        return $this->db->lastInsertId();
    }
}

