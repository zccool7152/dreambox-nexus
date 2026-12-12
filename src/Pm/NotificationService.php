<?php
declare(strict_types=1);

namespace Nexus\Pm;

/**
 * In-App Notification & Activity Feed Service for Humans and AI Agents
 */
class NotificationService
{
    private CollaborationRepository $repo;

    public function __construct(CollaborationRepository $repo)
    {
        $this->repo = $repo;
    }

    /**
     * Dispatch an in-app notification to a human user or AI agent (skips self-notifications).
     *
     * @return array<string, mixed>|null
     */
    public function notify(
        string $recipientId,
        string $recipientType,
        string $projectId,
        ?string $taskId,
        string $eventType,
        string $title,
        ?string $body,
        string $actorId,
        string $actorType = 'human'
    ): ?array {
        $recipientId = trim($recipientId);
        if ($recipientId === '' || $recipientId === $actorId) {
            return null;
        }

        return $this->repo->createNotification([
            'recipient_id' => $recipientId,
            'recipient_type' => $recipientType === 'agent' ? 'agent' : 'human',
            'project_id' => $projectId,
            'task_id' => $taskId,
            'event_type' => $eventType,
            'title' => substr(trim($title), 0, 200),
            'body' => $body !== null ? substr(trim($body), 0, 1000) : null,
            'actor_id' => $actorId,
            'actor_type' => $actorType === 'agent' ? 'agent' : 'human',
        ]);
    }

    /**
     * Record a project or task activity event.
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function recordActivity(
        string $projectId,
        ?string $taskId,
        string $actorId,
        string $actorType,
        string $eventType,
        string $summary,
        array $payload = []
    ): array {
        return $this->repo->createActivity([
            'project_id' => $projectId,
            'task_id' => $taskId,
            'actor_id' => $actorId,
            'actor_type' => $actorType === 'agent' ? 'agent' : 'human',
            'event_type' => $eventType,
            'summary' => substr(trim($summary), 0, 255),
            'payload' => $payload,
        ]);
    }

    /**
     * @return array{notifications: array<int, array<string, mixed>>, unread_count: int}
     */
    public function listForRecipient(string $recipientId, bool $unreadOnly = false, int $limit = 50): array
    {
        $items = $this->repo->listNotificationsByRecipient($recipientId, $unreadOnly, $limit);
        $unread = 0;
        foreach ($this->repo->listNotificationsByRecipient($recipientId, true, 200) as $_) {
            $unread++;
        }
        return [
            'notifications' => $items,
            'unread_count' => $unread,
        ];
    }

    public function markRead(string $notificationId, string $recipientId): bool
    {
        return $this->repo->markNotificationRead($notificationId, $recipientId);
    }

    public function markAllRead(string $recipientId): int
    {
        return $this->repo->markAllNotificationsRead($recipientId);
    }
}
