<?php
/**
 * Nexus PM Sprint 5 — Task Drawer Collaboration Partial
 * Threaded Comments (@mentions), Private Attachments & Chronological Activity Feed
 */
?>
<hr class="pm-divider">

<section class="pm-collab-section" aria-label="Task comments">
    <div class="pm-section-head">
        <h3 class="h6 mb-0">Comments &amp; @Mentions</h3>
        <span class="small text-muted" id="pmCommentCount">0</span>
    </div>
    <div id="pmCommentList" class="pm-comment-list"></div>

    <form id="pmCommentForm" class="pm-form-grid">
        <input type="hidden" name="parent_comment_id" id="pmReplyParentId" value="">
        <div id="pmReplyBanner" class="pm-reply-banner" hidden>
            <span id="pmReplyBannerText">Replying to comment</span>
            <button type="button" id="pmCancelReplyBtn" class="pm-btn pm-btn-ghost pm-btn-sm">Cancel</button>
        </div>
        <div class="pm-field">
            <label for="pmCommentBody">Add Comment (Markdown &amp; @mentions supported)</label>
            <textarea id="pmCommentBody" name="body" class="pm-textarea" rows="2" maxlength="8000" placeholder="Type @agent-slug or @user_id to notify..." required></textarea>
        </div>
        <button type="submit" class="pm-btn pm-btn-primary pm-btn-full">Post Comment</button>
    </form>
</section>

<hr class="pm-divider">

<section class="pm-collab-section" aria-label="Private attachments">
    <div class="pm-section-head">
        <h3 class="h6 mb-0">Private Attachments</h3>
        <span class="small text-muted">0700 Isolated Storage</span>
    </div>
    <div id="pmAttachmentList" class="pm-attachment-list"></div>

    <?php if (!empty($canManage)): ?>
        <form id="pmAttachmentForm" class="pm-upload-zone" enctype="multipart/form-data">
            <label class="pm-upload-label" for="pmAttachmentFile">
                <span>Drop a file here or click to upload (PNG, JPG, WebP, SVG, PDF, TXT, JSON · max 10MB)</span>
                <input id="pmAttachmentFile" name="file" type="file" class="pm-file-input">
            </label>
            <button type="submit" class="pm-btn pm-btn-secondary pm-btn-sm">Upload Privately</button>
        </form>
    <?php endif; ?>
</section>

<hr class="pm-divider">

<section class="pm-collab-section" aria-label="Task activity feed">
    <h3 class="h6 mb-1">Activity Stream</h3>
    <div id="pmActivityList" class="pm-activity-list"></div>
</section>
