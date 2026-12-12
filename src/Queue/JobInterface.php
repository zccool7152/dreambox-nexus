<?php
declare(strict_types=1);

namespace Nexus\Queue;

/**
 * Contract for executable asynchronous background jobs.
 */
interface JobInterface
{
    public function handle(array $data): void;
}

