<?php
declare(strict_types=1);

namespace Nexus\Panel\Migration;

/**
 * Contract for source control panel backup archive parsers.
 */
interface ArchiveParserInterface
{
    public function panelType(): string;

    public function canParse(string $extractedDir): bool;

    /**
     * Parse extracted staging directory into a normalized DBPanel migration plan.
     *
     * @return array{
     *   source_panel: string,
     *   account: array<string, mixed>,
     *   domains: list<string>,
     *   databases: list<array<string, mixed>>,
     *   mailboxes: list<array<string, mixed>>,
     *   forwarders: list<array<string, mixed>>,
     *   dns_records: list<array<string, mixed>>,
     *   cron_jobs: list<string>,
     *   ssl_certs: list<string>,
     *   homedir_path: ?string,
     *   warnings: list<string>
     * }
     */
    public function parse(string $extractedDir): array;
}
