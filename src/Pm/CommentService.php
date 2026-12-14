<?php
declare(strict_types=1);

namespace Nexus\Pm;

use InvalidArgumentException;
use Nexus\Security\Sanitizer;

/**
 * Threaded Comment Service with XSS-Safe Markdown Rendering & @mention Dispatch
 */
class CommentService
{
    private CollaborationRepository $collabRepo;
    private NotificationService $notifService;
    private ?AgentRepository $agentRepo;

    public function __construct(
        CollaborationRepository $collabRepo,
        NotificationService $notifService,
        ?AgentRepository $agentRepo = null
    ) {
        $this->collabRepo = $collabRepo;
        $this->notifService = $notifService;
        $this->agentRepo = $agentRepo;
    }

    /**
     * Render raw Markdown into strictly XSS-safe HTML.
     * Every raw HTML tag is encoded by Sanitizer::cleanString() first.
     */
    public function renderSafeMarkdown(string $raw): string
    {
        $escaped = Sanitizer::cleanString($raw);
        if ($escaped === '') {
            return '';
        }

        // 1. Inline code `...`
        $html = (string)preg_replace('/`([^`\r\n]+)`/', '<code>$1</code>', $escaped);

        // 2. Bold **...**
        $html = (string)preg_replace('/\*\*([^*\r\n]+)\*\*/', '<strong>$1</strong>', $html);

        // 3. Italic *...*
        $html = (string)preg_replace('/(?<!\*)\*([^*\r\n]+)\*(?!\*)/', '<em>$1</em>', $html);

        // 4. Safe links [text](https://...) — strictly http:// or https:// only
        //    Protect rendered <a> tags with placeholders so @mention highlighting never corrupts href attributes.
        $linkPlaceholders = [];
        $html = (string)preg_replace_callback(
            '/\[([^\]]+)\]\((https?:\/\/[^\s\)\'"<>]+)\)/i',
            static function (array $m) use (&$linkPlaceholders): string {
                $label = $m[1];
                $url = $m[2];
                $token = "\x00LINK" . count($linkPlaceholders) . "\x00";
                $linkPlaceholders[$token] = '<a href="' . $url . '" target="_blank" rel="noopener noreferrer">' . $label . '</a>';
                return $token;
            },
            $html
        );

        // 5. Highlight @mentions (outside protected <a> link tags)
        $html = (string)preg_replace(
            '/(?<![a-zA-Z0-9._%+-])@([a-zA-Z0-9._-]{2,64})\b/',
            '<span class="pm-mention">@$1</span>',
            $html
        );

        if ($linkPlaceholders !== []) {
            $html = strtr($html, $linkPlaceholders);
        }

        // 6. Line breaks
        return nl2br($html, false);
    }

    /**
     * Extract unique @mention handles (ignoring email addresses).
     *
     * @return array<int, string>
     */
    public function extractMentions(string $raw): array
    {
        if (!preg_match_all('/(?<![a-zA-Z0-9._%+-])@([a-zA-Z0-9._-]{2,64})\b/', $raw, $matches)) {
            return [];
        }
        $unique = [];
        foreach ($matches[1] as $handle) {
            $clean = trim($handle);
            if ($clean !== '') {
                $unique[$clean] = true;
            }
        }
        return array_keys($unique);
    }

    /**
     * Create a comment, record activity, and notify mentioned humans/agents.
     *
     * @param array<string, mixed> $task
     * @return array{comment: array<string, mixed>, notifications_sent: int}
     */
    public function postComment(
        array $task,
        string $bodyRaw,
        string $authorId,
        string $authorType = 'human',
        ?string $parentCommentId = null
    ): array {
        $trimmed = trim(str_replace(chr(0), '', $bodyRaw));
        if ($trimmed === '' || strlen($trimmed) > 8000) {
            throw new InvalidArgumentException('Comment body is required (max 8000 chars).', 422);
        }

        $taskId = (string)$task['id'];
        $projectId = (string)$task['project_id'];
        $taskKey = (string)($task['task_key'] ?? $taskId);

        if ($parentCommentId !== null && trim($parentCommentId) !== '') {
            $parent = $this->collabRepo->findCommentById($parentCommentId);
            if ($parent === null || ($parent['task_id'] ?? '') !== $taskId) {
                throw new InvalidArgumentException('Parent comment not found on this work item.', 422);
            }
            $parentCommentId = (string)$parent['id'];
        } else {
            $parentCommentId = null;
        }

        $mentions = $this->extractMentions($trimmed);
        $bodyHtml = $this->renderSafeMarkdown($trimmed);

        $comment = $this->collabRepo->createComment([
            'project_id' => $projectId,
            'task_id' => $taskId,
            'parent_comment_id' => $parentCommentId,
            'author_id' => $authorId,
            'author_type' => $authorType,
            'body_raw' => $trimmed,
            'body_html' => $bodyHtml,
            'mentions' => $mentions,
        ]);

        $this->notifService->recordActivity(
            $projectId,
            $taskId,
            $authorId,
            $authorType,
            'comment.created',
            "{$authorId} commented on {$taskKey}",
            [
                'comment_id' => $comment['id'],
                'parent_comment_id' => $parentCommentId,
                'mentions' => $mentions,
            ]
        );

        // Dispatch @mention notifications
        $notified = 0;
        $snippet = substr($trimmed, 0, 140);
        $notifiedIds = [$authorId => true];
        foreach ($mentions as $handle) {
            $recipientId = $handle;
            $recipientType = 'human';

            // Resolve AI agent slug to agent ID if registered
            if ($this->agentRepo !== null) {
                $agent = $this->agentRepo->findAgentBySlug(strtolower($handle));
                if ($agent !== null) {
                    $recipientId = (string)$agent['id'];
                    $recipientType = 'agent';
                } elseif (str_starts_with($handle, 'agt_')) {
                    $recipientType = 'agent';
                }
            } elseif (str_starts_with($handle, 'agt_')) {
                $recipientType = 'agent';
            }

            $res = $this->notifService->notify(
                $recipientId,
                $recipientType,
                $projectId,
                $taskId,
                'mention',
                "Mentioned on {$taskKey}",
                "{$authorId} mentioned @{$handle}: {$snippet}",
                $authorId,
                $authorType
            );
            if ($res !== null) {
                $notified++;
                $notifiedIds[$recipientId] = true;
            }
        }

        // Notify task watchers who were not already mentioned
        $watchers = (array)($task['metadata']['watchers'] ?? []);
        foreach ($watchers as $watcherId) {
            $watcherId = trim((string)$watcherId);
            if ($watcherId === '' || isset($notifiedIds[$watcherId])) {
                continue;
            }
            $res = $this->notifService->notify(
                $watcherId,
                str_starts_with($watcherId, 'agt_') ? 'agent' : 'human',
                $projectId,
                $taskId,
                'comment',
                "New comment on {$taskKey}",
                "{$authorId} commented on {$taskKey}: {$snippet}",
                $authorId,
                $authorType
            );
            if ($res !== null) {
                $notified++;
                $notifiedIds[$watcherId] = true;
            }
        }

        return [
            'comment' => $comment,
            'notifications_sent' => $notified,
        ];
    }
}
