<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;
use RuntimeException;

/**
 * Reusable Project Workspace Template Service
 */
class TemplateService
{
    private ViewsAndTemplatesRepository $repo;
    private ProjectRepository $projectRepo;
    private TaskRepository $taskRepo;

    public function __construct(
        ViewsAndTemplatesRepository $repo,
        ProjectRepository $projectRepo,
        TaskRepository $taskRepo
    ) {
        $this->repo = $repo;
        $this->projectRepo = $projectRepo;
        $this->taskRepo = $taskRepo;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listTemplates(): array
    {
        return $this->repo->listTemplates();
    }

    /**
     * Instantiate a new project workspace and seed all starter tasks from a template.
     *
     * @return array{project: array<string, mixed>, tasks_created: int, template_slug: string}
     */
    public function instantiate(
        string $templateIdOrSlug,
        string $projectKey,
        string $projectName,
        string $ownerId,
        string $visibility = 'private'
    ): array {
        $template = $this->repo->findTemplateByIdOrSlug($templateIdOrSlug);
        if ($template === null) {
            throw new RuntimeException('Project template not found.', 404);
        }

        $key = strtoupper(trim($projectKey));
        $name = trim($projectName);
        if (!preg_match('/^[A-Z][A-Z0-9_-]{1,15}$/', $key)) {
            throw new InvalidArgumentException('project_key must be 2-16 uppercase alphanumeric characters starting with a letter.', 422);
        }
        if ($name === '' || mb_strlen($name) > 120) {
            throw new InvalidArgumentException('name is required (1-120 chars).', 422);
        }

        $project = $this->projectRepo->create([
            'project_key' => $key,
            'name' => $name,
            'description' => (string)($template['description'] ?? ''),
            'visibility' => in_array($visibility, ['private', 'internal', 'public'], true) ? $visibility : 'private',
        ], $ownerId);

        $createdCount = 0;
        foreach ((array)($template['starter_tasks'] ?? []) as $st) {
            if (!is_array($st) || trim((string)($st['title'] ?? '')) === '') {
                continue;
            }
            $this->taskRepo->create((string)$project['id'], $key, $st, $ownerId);
            $createdCount++;
        }

        return [
            'project' => $project,
            'tasks_created' => $createdCount,
            'template_slug' => (string)$template['slug'],
        ];
    }
}
