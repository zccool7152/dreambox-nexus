<?php
declare(strict_types=1);

/**
 * Dreambox Nexus: Public Apps Showcase Registry
 *
 * Add future apps here as associative entries keyed by slug.
 * Currently showcasing PocketPDF exclusively.
 */
return [
    'pocketpdf' => [
        'slug' => 'pocketpdf',
        'name' => 'PocketPDF',
        'wordmark_bold' => 'Pocket',
        'wordmark_light' => 'PDF',
        'subtitle' => 'Offline PDF Scanner & Document Utility',
        'tagline' => '100% Offline. Yours Forever.',
        'status' => 'Android v1.0 • Live on Google Play',
        'is_live' => true,
        'play_store_url' => 'https://play.google.com/store/apps/details?id=com.dreambox.pocketpdf',
        'platform' => 'Android (Kotlin + Jetpack Compose)',
        'pricing' => 'Free Core • $6.99 One-Time Pro',
        'package_id' => 'com.dreambox.pocketpdf',
        'palette' => [
            'primary' => '#087068',
            'navy' => '#172234',
            'accent' => '#E85050',
            'surface' => '#F6F5F0',
            'teal_light' => '#4FD1C5',
        ],
        'icon' => '/brand/apps/pocketpdf/icon.png',
        'hero' => '/brand/apps/pocketpdf/hero.png',
        'promises' => [
            '100% Offline (No INTERNET Perm)',
            'Zero Ads & Zero Trackers',
            '$6.99 Once — No Subscriptions',
            'No Account Required',
        ],
        'summary' => 'A fast, privacy-first Android PDF scanner and document toolkit built for everyday reliability — even on 3GB–4GB RAM devices. Scan, clean, merge, compress, and sign sensitive documents entirely on-device without cloud uploads, ad SDKs, logins, or recurring monthly fees.',
        'engines' => [
            [
                'icon' => 'scan',
                'title' => 'Scan & Clean',
                'metric' => '150–200 DPI',
                'description' => 'Capture crisp pages with edge detection and high-contrast Darkroom Review Mode for quick inspection before saving.',
            ],
            [
                'icon' => 'merge',
                'title' => 'Merge & Reorder',
                'metric' => 'Low-RAM Safe',
                'description' => 'Combine and rearrange multi-page PDFs with memory-safe page-by-page streaming built for budget and mid-range phones.',
            ],
            [
                'icon' => 'compress',
                'title' => 'Compress PDF',
                'metric' => '3 Offline Presets',
                'description' => 'Shrink file sizes locally with Light, Balanced, and Maximum presets so attachments stay crisp and easy to share.',
            ],
            [
                'icon' => 'sign',
                'title' => 'Quick Sign & Vault',
                'metric' => 'Local Ink',
                'description' => 'Stamp handwritten signatures directly onto documents and keep files organized inside a private on-device vault.',
            ],
        ],
        'privacy_proof' => [
            'Android INTERNET & ACCESS_NETWORK_STATE permissions stripped at manifest level',
            'Zero ad SDKs, zero analytics, zero crash trackers, zero cloud uploads',
            'Engineered for reliable performance on 3–4 GB RAM Android devices',
            'Automatic Google Play one-time purchase restoration without an account',
        ],
        'screenshots' => [
            [
                'src' => '/brand/apps/pocketpdf/01_home_offline.png',
                'label' => 'Home',
                'caption' => 'Home — 100% Offline, No Ads & Private Recent Documents',
            ],
            [
                'src' => '/brand/apps/pocketpdf/02_scan_review_dark.png',
                'label' => 'Scan Review',
                'caption' => 'Darkroom Scan Review — 175 DPI Cleanup & Signature Preview',
            ],
            [
                'src' => '/brand/apps/pocketpdf/03_merge_reorder.png',
                'label' => 'Merge',
                'caption' => 'Merge & Reorder — Low-RAM Page-by-Page Streaming',
            ],
            [
                'src' => '/brand/apps/pocketpdf/04_compress_offline.png',
                'label' => 'Compress',
                'caption' => 'Offline Compression — Light, Balanced & Maximum Presets',
            ],
            [
                'src' => '/brand/apps/pocketpdf/05_quick_sign.png',
                'label' => 'Quick Sign',
                'caption' => 'Quick Ink Sign — Two-Tap Local Signature Stamping',
            ],
            [
                'src' => '/brand/apps/pocketpdf/06_pro_once_no_subs.png',
                'label' => 'Pro Once',
                'caption' => 'Transparent Pricing — Free Core & $6.99 One-Time Pro Unlock',
            ],
        ],
    ],
];
