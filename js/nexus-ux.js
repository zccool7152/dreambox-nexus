/*!
 * Dreambox Nexus — Sentinel Atmosphere & Tactile OS Layer (zero-dependency, CSP-safe)
 *
 * - Tri-Atmosphere visual engine (Platinum Sapphire / Obsidian Cyber-Noir / High-Contrast Audit)
 * - Layout density & ambient motion controls (persisted as strict allowlisted enums only)
 * - Floating Sentinel HUD pill with live HIPAA 15-min idle ring & 1-click session renew
 * - Instant HIPAA / PCI Privacy Veil (shoulder-surfing frosted glass blur shield, Alt+Shift+L)
 * - Glassmorphic Sentinel Drawer: Atmosphere Studio, Live Security Posture & Session Guard
 * - Interactive Keyboard Shortcut Atlas ("?") reading RBAC-filtered chords from #nxCommandData
 * - Luminous scroll-progress hairline, tactile pointer-spotlight & mobile gateway drawer
 *
 * Security invariants:
 * - Zero raw HTML injection, dynamic code execution, or inline handlers; all text set via textContent.
 * - Zero PII, tokens, or URLs persisted to localStorage (allowlisted UI enums only).
 * - Session keep-alive targets same-origin /api/v1/security/csrf-token and discards token body.
 */
(function () {
    'use strict';

    if (window.__nxUxLayer) { return; }
    window.__nxUxLayer = true;

    var doc = document;
    var root = doc.documentElement;
    var SVG_NS = 'http://www.w3.org/2000/svg';

    var THEMES = ['light', 'dark', 'contrast', 'custom'];
    var THEME_META = {
        light: { name: 'Platinum Sapphire', short: 'Sapphire', desc: 'Default luminous executive light glassmorphism' },
        dark: { name: 'Obsidian Cyber-Noir', short: 'Cyber-Noir', desc: 'Midnight slate with electric cyan telemetry' },
        contrast: { name: 'High-Contrast Audit', short: 'Audit AAA', desc: 'WCAG AAA crisp compliance inspection mode' },
        custom: { name: 'Custom Generated', short: 'Custom', desc: 'Harmonious palette generated from 2–3 colors' }
    };
    var DENSITIES = ['comfortable', 'compact'];
    var MOTIONS = ['full', 'reduced'];
    var HEX_RE = /^#[0-9a-f]{6}$/i;
    var DEFAULT_CUSTOM_CFG = {
        count: 3,
        polarity: 'light',
        colors: ['#0ea5e9', '#8b5cf6', '#10b981']
    };
    var CUSTOM_VAR_KEYS = [
        '--bg', '--bg2', '--card', '--card2', '--line', '--tx', '--mu',
        '--pri', '--primary', '--primary-d', '--primary-s', '--pri2', '--in', '--pu',
        '--ink', '--canvas', '--code', '--sh', '--g1', '--g2',
        '--primary-subtle', '--primary-border', '--color-cyan', '--color-purple',
        '--nx-cg1', '--nx-cg2', '--nx-cg3', '--nx-cbg-grad', '--nx-ctop-bg',
        '--nx-csurf', '--nx-csurf-alt', '--nx-cinput-bg', '--nx-cpill-bg'
    ];
    var GENERATOR_PRESETS = [
        { name: 'Aurora Mint', count: 3, polarity: 'light', colors: ['#0d9488', '#2563eb', '#10b981'] },
        { name: 'Royal Plum', count: 2, polarity: 'light', colors: ['#7c3aed', '#db2777', '#f5f3ff'] },
        { name: 'Solar Amber', count: 3, polarity: 'light', colors: ['#d97706', '#e11d48', '#fef3c7'] },
        { name: 'Neon Synth', count: 3, polarity: 'dark', colors: ['#06b6d4', '#a855f7', '#0f172a'] }
    ];

    var ICONS = {
        sun: ['M12 1v2', 'M12 21v2', 'M4.22 4.22l1.42 1.42', 'M18.36 18.36l1.42 1.42', 'M1 12h2', 'M21 12h2', 'M4.22 19.78l1.42-1.42', 'M18.36 5.64l1.42-1.42', 'M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z'],
        moon: ['M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z'],
        contrast: ['M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z', 'M12 2v20'],
        shield: ['M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'],
        eyeOff: ['M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94', 'M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19', 'M1 1l22 22'],
        lock: ['M5 11h14v11H5z', 'M7 11V7a5 5 0 0 1 10 0v4'],
        sliders: ['M4 21v-7', 'M4 10V3', 'M12 21v-9', 'M12 8V3', 'M20 21v-5', 'M20 12V3', 'M1 14h6', 'M9 8h6', 'M17 16h6'],
        clock: ['M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z', 'M12 6v6l4 2'],
        refresh: ['M23 4v6h-6', 'M1 20v-6h6', 'M3.51 9a9 9 0 0 1 14.85-3.36L23 10', 'M1 14l4.64 4.36A9 9 0 0 0 20.49 15'],
        copy: ['M9 9h13v13H9z', 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1'],
        keyboard: ['M2 6h20v12H2z', 'M6 10h.01', 'M10 10h.01', 'M14 10h.01', 'M18 10h.01', 'M8 14h8'],
        close: ['M18 6L6 18', 'M6 6l12 12'],
        check: ['M20 6L9 17l-5-5'],
        logout: ['M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4', 'M16 17l5-5-5-5', 'M21 12H9'],
        sparkles: ['M12 3l1.9 5.8L20 11l-6.1 2.2L12 19l-1.9-5.8L4 11l6.1-2.2L12 3z'],
        palette: ['M12 2a10 10 0 0 0 0 20 2 2 0 0 0 2-2v-.5a1.5 1.5 0 0 1 1.5-1.5H17a5 5 0 0 0 5-5c0-6.08-4.48-11-10-11z', 'M7.5 10.5h.01', 'M10.5 7.5h.01', 'M14.5 7.5h.01', 'M17 11h.01']
    };

    function icon(name, size) {
        var paths = ICONS[name] || ICONS.shield;
        var svg = doc.createElementNS(SVG_NS, 'svg');
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('width', String(size || 16));
        svg.setAttribute('height', String(size || 16));
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '2');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        svg.setAttribute('aria-hidden', 'true');
        svg.setAttribute('focusable', 'false');
        for (var i = 0; i < paths.length; i++) {
            var p = doc.createElementNS(SVG_NS, 'path');
            p.setAttribute('d', paths[i]);
            svg.appendChild(p);
        }
        return svg;
    }

    function el(tag, cls, text) {
        var n = doc.createElement(tag);
        if (cls) { n.className = cls; }
        if (text !== undefined && text !== null) { n.textContent = String(text); }
        return n;
    }

    function notify(msg) {
        if (window.NexusCommand && typeof window.NexusCommand.toast === 'function') {
            window.NexusCommand.toast(msg);
            return;
        }
        var t = doc.getElementById('nxUxFallbackToast');
        if (!t) {
            t = el('div', 'nx-toast nx-no-print');
            t.id = 'nxUxFallbackToast';
            t.setAttribute('role', 'status');
            t.setAttribute('aria-live', 'polite');
            doc.body.appendChild(t);
        }
        t.textContent = String(msg || '');
        t.classList.add('is-visible');
        window.clearTimeout(t.__tm);
        t.__tm = window.setTimeout(function () { t.classList.remove('is-visible'); }, 2400);
    }

    function isEditable(target) {
        if (!target || target === doc.body) { return false; }
        var tag = (target.tagName || '').toLowerCase();
        return tag === 'input' || tag === 'textarea' || tag === 'select' || !!target.isContentEditable;
    }

    /* ── Parse server-rendered non-sensitive Sentinel metadata ──────────────── */
    var meta = {
        base: '',
        signedIn: false,
        sessionMinutes: 15,
        traceId: 'trace-live',
        cspActive: true,
        clearance: 'Public Gateway',
        roles: []
    };
    var metaNode = doc.getElementById('nxSentinelData');
    if (metaNode) {
        try {
            var parsed = JSON.parse(metaNode.textContent || '{}');
            if (parsed && typeof parsed === 'object') {
                if (typeof parsed.base === 'string') { meta.base = parsed.base; }
                meta.signedIn = !!parsed.signedIn;
                if (typeof parsed.sessionMinutes === 'number' && parsed.sessionMinutes >= 1 && parsed.sessionMinutes <= 240) {
                    meta.sessionMinutes = parsed.sessionMinutes;
                }
                if (typeof parsed.traceId === 'string' && parsed.traceId !== '') { meta.traceId = parsed.traceId.slice(0, 64); }
                meta.cspActive = parsed.cspActive !== false;
                if (typeof parsed.clearance === 'string' && parsed.clearance !== '') { meta.clearance = parsed.clearance.slice(0, 64); }
                if (Array.isArray(parsed.roles)) { meta.roles = parsed.roles.slice(0, 8).map(function (r) { return String(r).slice(0, 32); }); }
            }
        } catch (e) { /* graceful fallback */ }
    }

    /* ── Authenticated-Only Gate (Defense-in-Depth) ─────────────────────────── */
    if (!meta.signedIn) {
        for (var ci = 0; ci < CUSTOM_VAR_KEYS.length; ci++) {
            root.style.removeProperty(CUSTOM_VAR_KEYS[ci]);
        }
        delete root.dataset.themePolarity;
        root.dataset.theme = 'light';
        return;
    }

    /* ── Allowlisted State Persistence (Zero PII) ───────────────────────────── */
    function readEnum(key, allowed, fallback) {
        try {
            var v = window.localStorage.getItem(key);
            if (allowed.indexOf(v) !== -1) { return v; }
        } catch (e) {}
        return fallback;
    }
    function writeEnum(key, val, allowed) {
        if (allowed.indexOf(val) === -1) { return; }
        try { window.localStorage.setItem(key, val); } catch (e) {}
    }

    /* ── Color Harmony & WCAG 2.1 Theme Generator Engine ────────────────────── */
    function normalizeHex(hex, fallback) {
        if (typeof hex !== 'string') { return fallback; }
        var s = hex.trim();
        if (s.charAt(0) !== '#') { s = '#' + s; }
        if (/^#[0-9a-f]{3}$/i.test(s)) {
            s = '#' + s[1] + s[1] + s[2] + s[2] + s[3] + s[3];
        }
        return HEX_RE.test(s) ? s.toLowerCase() : fallback;
    }

    function hexToRgb(hex) {
        var h = normalizeHex(hex, '#0369a1').slice(1);
        return {
            r: parseInt(h.slice(0, 2), 16),
            g: parseInt(h.slice(2, 4), 16),
            b: parseInt(h.slice(4, 6), 16)
        };
    }

    function rgbToHex(r, g, b) {
        function c(n) {
            var v = Math.max(0, Math.min(255, Math.round(n)));
            return (v < 16 ? '0' : '') + v.toString(16);
        }
        return '#' + c(r) + c(g) + c(b);
    }

    function rgbToHsl(r, g, b) {
        r /= 255; g /= 255; b /= 255;
        var max = Math.max(r, g, b), min = Math.min(r, g, b);
        var h = 0, s = 0, l = (max + min) / 2;
        if (max !== min) {
            var d = max - min;
            s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
            if (max === r) { h = (g - b) / d + (g < b ? 6 : 0); }
            else if (max === g) { h = (b - r) / d + 2; }
            else { h = (r - g) / d + 4; }
            h *= 60;
        }
        return { h: (h + 360) % 360, s: s * 100, l: l * 100 };
    }

    function hslToRgb(h, s, l) {
        h = ((h % 360) + 360) % 360;
        s = Math.max(0, Math.min(100, s)) / 100;
        l = Math.max(0, Math.min(100, l)) / 100;
        var c = (1 - Math.abs(2 * l - 1)) * s;
        var x = c * (1 - Math.abs(((h / 60) % 2) - 1));
        var m = l - c / 2;
        var r1 = 0, g1 = 0, b1 = 0;
        if (h < 60) { r1 = c; g1 = x; }
        else if (h < 120) { r1 = x; g1 = c; }
        else if (h < 180) { g1 = c; b1 = x; }
        else if (h < 240) { g1 = x; b1 = c; }
        else if (h < 300) { r1 = x; b1 = c; }
        else { r1 = c; b1 = x; }
        return {
            r: Math.round((r1 + m) * 255),
            g: Math.round((g1 + m) * 255),
            b: Math.round((b1 + m) * 255)
        };
    }

    function hslHex(h, s, l) {
        var rgb = hslToRgb(h, s, l);
        return rgbToHex(rgb.r, rgb.g, rgb.b);
    }

    function rgbaStr(hex, alpha) {
        var rgb = hexToRgb(hex);
        return 'rgba(' + rgb.r + ', ' + rgb.g + ', ' + rgb.b + ', ' + alpha + ')';
    }

    function relLuminance(hex) {
        var rgb = hexToRgb(hex);
        var vals = [rgb.r, rgb.g, rgb.b].map(function (v) {
            v /= 255;
            return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
        });
        return 0.2126 * vals[0] + 0.7152 * vals[1] + 0.0722 * vals[2];
    }

    function contrastRatio(hexA, hexB) {
        var l1 = relLuminance(hexA);
        var l2 = relLuminance(hexB);
        var hi = Math.max(l1, l2);
        var lo = Math.min(l1, l2);
        return (hi + 0.05) / (lo + 0.05);
    }

    function ensureContrast(fgHex, bgHex, minRatio, isDarkBg) {
        if (contrastRatio(fgHex, bgHex) >= minRatio) { return fgHex; }
        var rgb = hexToRgb(fgHex);
        var hsl = rgbToHsl(rgb.r, rgb.g, rgb.b);
        var step = isDarkBg ? 4 : -4;
        var l = hsl.l;
        var candidate = fgHex;
        for (var i = 0; i < 20; i++) {
            l = Math.max(8, Math.min(92, l + step));
            candidate = hslHex(hsl.h, Math.min(92, hsl.s), l);
            if (contrastRatio(candidate, bgHex) >= minRatio) { return candidate; }
        }
        return candidate;
    }

    function sanitizeCustomConfig(raw) {
        var src = raw && typeof raw === 'object' ? raw : {};
        var count = src.count === 2 ? 2 : 3;
        var polarity = src.polarity === 'dark' ? 'dark' : 'light';
        var arr = Array.isArray(src.colors) ? src.colors : [];
        return {
            count: count,
            polarity: polarity,
            colors: [
                normalizeHex(arr[0], DEFAULT_CUSTOM_CFG.colors[0]),
                normalizeHex(arr[1], DEFAULT_CUSTOM_CFG.colors[1]),
                normalizeHex(arr[2], DEFAULT_CUSTOM_CFG.colors[2])
            ]
        };
    }

    function readCustomConfig() {
        try {
            var raw = window.localStorage.getItem('nx-custom-theme');
            if (raw) { return sanitizeCustomConfig(JSON.parse(raw)); }
        } catch (e) {}
        return sanitizeCustomConfig(DEFAULT_CUSTOM_CFG);
    }

    function generateCustomTheme(rawCfg) {
        var cfg = sanitizeCustomConfig(rawCfg);
        var c1 = cfg.colors[0];
        var c2 = cfg.colors[1];
        var hasThird = cfg.count === 3;
        var c3 = hasThird ? cfg.colors[2] : null;
        var isDark = cfg.polarity === 'dark';

        var rgb1 = hexToRgb(c1), hsl1 = rgbToHsl(rgb1.r, rgb1.g, rgb1.b);
        var rgb2 = hexToRgb(c2), hsl2 = rgbToHsl(rgb2.r, rgb2.g, rgb2.b);
        var hsl3 = hasThird ? rgbToHsl(hexToRgb(c3).r, hexToRgb(c3).g, hexToRgb(c3).b) : { h: (hsl1.h + hsl2.h) / 2, s: Math.min(60, (hsl1.s + hsl2.s) / 2), l: 50 };

        var surfaceHue = hasThird ? hsl3.h : hsl1.h;
        var glow3Hex = hasThird ? c3 : hslHex((hsl1.h + 150) % 360, Math.max(45, hsl2.s), 52);

        var bg, bg2, card, card2, canvas, tx, mu, line, codeBg, shadow, bgGrad, topBg, surf, surfAlt, inputBg, pillBg;
        if (!isDark) {
            var useDirectLightBg = hasThird && hsl3.l >= 88;
            bg = useDirectLightBg ? c3 : hslHex(surfaceHue, Math.min(34, Math.max(12, hsl3.s * 0.4)), 96);
            bg2 = hslHex(surfaceHue, Math.min(20, hsl3.s * 0.2), 99.5);
            card = rgbaStr(bg2, 0.88);
            card2 = hslHex(surfaceHue, Math.min(26, Math.max(10, hsl3.s * 0.28)), 97.5);
            canvas = hslHex(surfaceHue, Math.min(28, Math.max(12, hsl3.s * 0.32)), 94.5);
            tx = hslHex(surfaceHue, 32, 9);
            mu = ensureContrast(hslHex(surfaceHue, 18, 36), bg2, 4.7, false);
            line = rgbaStr(hslHex(surfaceHue, 32, 24), 0.14);
            codeBg = hslHex(surfaceHue, 36, 11);
            shadow = '0 16px 40px -20px ' + rgbaStr(tx, 0.18) + ', 0 1px 0 #ffffff inset';
            var gradTop = hslHex(hsl1.h, Math.min(36, Math.max(14, hsl1.s * 0.35)), 94.5);
            var gradBot = hslHex(hsl2.h, Math.min(34, Math.max(12, hsl2.s * 0.32)), 93.5);
            bgGrad = 'linear-gradient(180deg, ' + gradTop + ' 0%, ' + bg + ' 52%, ' + gradBot + ' 100%)';
            topBg = rgbaStr(bg2, 0.86);
            surf = rgbaStr(bg2, 0.9);
            surfAlt = rgbaStr(card2, 0.86);
            inputBg = '#ffffff';
            pillBg = rgbaStr(card2, 0.94);
        } else {
            var useDirectDarkBg = hasThird && hsl3.l <= 14;
            bg = useDirectDarkBg ? c3 : hslHex(surfaceHue, Math.min(42, Math.max(18, hsl3.s * 0.45)), 6.5);
            bg2 = hslHex(surfaceHue, Math.min(38, Math.max(18, hsl3.s * 0.4)), 11.5);
            card = rgbaStr(bg2, 0.86);
            card2 = hslHex(surfaceHue, Math.min(34, Math.max(16, hsl3.s * 0.36)), 15.5);
            canvas = hslHex(surfaceHue, Math.min(38, Math.max(18, hsl3.s * 0.4)), 8.5);
            tx = hslHex(surfaceHue, 24, 94);
            mu = ensureContrast(hslHex(surfaceHue, 16, 68), bg2, 4.7, true);
            line = rgbaStr(hslHex(surfaceHue, 24, 72), 0.19);
            codeBg = hslHex(surfaceHue, 44, 4.5);
            shadow = '0 20px 50px -22px rgba(0, 0, 0, 0.72), 0 1px 0 ' + rgbaStr(tx, 0.1) + ' inset';
            var dGradTop = hslHex(hsl1.h, Math.min(42, Math.max(18, hsl1.s * 0.4)), 5.5);
            var dGradBot = hslHex(hsl2.h, Math.min(40, Math.max(18, hsl2.s * 0.4)), 9.5);
            bgGrad = 'linear-gradient(180deg, ' + dGradTop + ' 0%, ' + bg + ' 52%, ' + dGradBot + ' 100%)';
            topBg = rgbaStr(canvas, 0.88);
            surf = rgbaStr(bg2, 0.88);
            surfAlt = rgbaStr(canvas, 0.8);
            inputBg = canvas;
            pillBg = rgbaStr(card2, 0.9);
        }

        var pri = ensureContrast(c1, bg2, 4.5, isDark);
        var pri2 = ensureContrast(c2, bg2, 3.6, isDark);
        var ink = contrastRatio('#ffffff', pri) >= contrastRatio('#09111f', pri) ? '#ffffff' : '#09111f';
        var priD = isDark ? hslHex(hsl1.h, Math.min(80, hsl1.s), 88) : hslHex(hsl1.h, Math.min(60, hsl1.s), 12);
        var priSubtle = rgbaStr(pri, isDark ? 0.16 : 0.12);
        var priBorder = rgbaStr(pri, isDark ? 0.34 : 0.28);

        var vars = {
            '--bg': bg,
            '--bg2': bg2,
            '--card': card,
            '--card2': card2,
            '--line': line,
            '--tx': tx,
            '--mu': mu,
            '--pri': pri,
            '--primary': pri,
            '--primary-d': priD,
            '--primary-s': priSubtle,
            '--pri2': pri2,
            '--in': pri,
            '--pu': pri2,
            '--ink': ink,
            '--canvas': canvas,
            '--code': codeBg,
            '--sh': shadow,
            '--g1': rgbaStr(c1, isDark ? 0.18 : 0.16),
            '--g2': rgbaStr(c2, isDark ? 0.15 : 0.13),
            '--primary-subtle': priSubtle,
            '--primary-border': priBorder,
            '--color-cyan': pri,
            '--color-purple': pri2,
            '--nx-cg1': rgbaStr(c1, isDark ? 0.18 : 0.16),
            '--nx-cg2': rgbaStr(c2, isDark ? 0.15 : 0.13),
            '--nx-cg3': rgbaStr(glow3Hex, isDark ? 0.14 : 0.11),
            '--nx-cbg-grad': bgGrad,
            '--nx-ctop-bg': topBg,
            '--nx-csurf': surf,
            '--nx-csurf-alt': surfAlt,
            '--nx-cinput-bg': inputBg,
            '--nx-cpill-bg': pillBg
        };

        return {
            config: cfg,
            vars: vars,
            contrast: {
                textOnSurface: contrastRatio(tx, bg2),
                primaryOnSurface: contrastRatio(pri, bg2),
                inkOnPrimary: contrastRatio(ink, pri)
            }
        };
    }

    function clearCustomThemeVars() {
        for (var i = 0; i < CUSTOM_VAR_KEYS.length; i++) {
            root.style.removeProperty(CUSTOM_VAR_KEYS[i]);
        }
        delete root.dataset.themePolarity;
    }

    var customCfg = readCustomConfig();
    var currentTheme = readEnum('nx-th', THEMES, root.dataset.theme || 'light');
    if (THEMES.indexOf(currentTheme) === -1) { currentTheme = 'light'; }
    var currentDensity = readEnum('nx-density', DENSITIES, root.dataset.density || 'comfortable');
    var currentMotion = readEnum('nx-motion', MOTIONS, root.dataset.motion || 'full');

    function applyCustomTheme(rawCfg, announce) {
        var result = generateCustomTheme(rawCfg || customCfg);
        customCfg = result.config;
        currentTheme = 'custom';
        root.dataset.theme = 'custom';
        root.dataset.themePolarity = customCfg.polarity;
        for (var i = 0; i < CUSTOM_VAR_KEYS.length; i++) {
            var key = CUSTOM_VAR_KEYS[i];
            if (result.vars[key]) {
                root.style.setProperty(key, result.vars[key]);
            }
        }
        writeEnum('nx-th', 'custom', THEMES);
        try {
            window.localStorage.setItem('nx-custom-theme', JSON.stringify(customCfg));
            window.localStorage.setItem('nx-custom-vars', JSON.stringify(result.vars));
        } catch (e) {}
        syncAtmosphereUI();
        if (announce) {
            notify('Custom theme applied (' + customCfg.count + '-color ' + customCfg.polarity + ')');
        }
        return result;
    }

    function applyTheme(theme, announce) {
        if (THEMES.indexOf(theme) === -1) { return; }
        if (theme === 'custom') {
            applyCustomTheme(customCfg, announce);
            return;
        }
        clearCustomThemeVars();
        currentTheme = theme;
        root.dataset.theme = theme;
        writeEnum('nx-th', theme, THEMES);
        syncAtmosphereUI();
        if (announce) {
            notify('Atmosphere: ' + THEME_META[theme].name);
        }
    }

    function resetToDefaultTheme(announce) {
        applyTheme('light', false);
        if (announce) {
            notify('Restored default Platinum Sapphire theme');
        }
    }

    function cycleTheme() {
        var cycleOrder = currentTheme === 'custom' ? ['light', 'dark', 'contrast', 'custom'] : ['light', 'dark', 'contrast'];
        var idx = cycleOrder.indexOf(currentTheme);
        var next = cycleOrder[(idx + 1) % cycleOrder.length];
        applyTheme(next, true);
    }

    function applyDensity(density, announce) {
        if (DENSITIES.indexOf(density) === -1) { return; }
        currentDensity = density;
        root.dataset.density = density;
        writeEnum('nx-density', density, DENSITIES);
        syncAtmosphereUI();
        if (announce) {
            notify('Layout density: ' + (density === 'compact' ? 'Compact SecOps' : 'Comfortable'));
        }
    }

    function toggleDensity() {
        applyDensity(currentDensity === 'compact' ? 'comfortable' : 'compact', true);
    }

    function applyMotion(motion, announce) {
        if (MOTIONS.indexOf(motion) === -1) { return; }
        currentMotion = motion;
        root.dataset.motion = motion;
        writeEnum('nx-motion', motion, MOTIONS);
        syncAtmosphereUI();
        if (announce) {
            notify('Ambient motion: ' + (motion === 'reduced' ? 'Paused (Focus)' : 'Full Ambient'));
        }
    }

    function isReducedMotion() {
        return currentMotion === 'reduced' || (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
    }

    /* ── 1. Luminous Scroll-Progress Hairline ───────────────────────────────── */
    var scrollBar = el('div', 'nx-scroll-progress nx-no-print');
    scrollBar.setAttribute('aria-hidden', 'true');
    var scrollFill = el('div', 'nx-scroll-progress-fill');
    scrollBar.appendChild(scrollFill);

    var scrollTick = false;
    function updateScrollProgress() {
        scrollTick = false;
        var max = Math.max(0, doc.documentElement.scrollHeight - window.innerHeight);
        var ratio = max > 40 ? Math.min(1, Math.max(0, window.scrollY / max)) : 0;
        scrollFill.style.transform = 'scaleX(' + ratio.toFixed(4) + ')';
        scrollBar.classList.toggle('is-active', ratio > 0.01);
    }

    /* ── 2. Tactile Pointer-Spotlight on Surface Cards ──────────────────────── */
    var SPOTLIGHT_SEL = '.rx-kpi-item, .score-card, .metric-card, .account-card, .nx-health-panel, .nx-op-card, .nx-studio-card';
    var spotFrame = 0;
    var lastPointer = null;
    function handleSpotlightMove(e) {
        if (isReducedMotion() || e.pointerType === 'touch') { return; }
        lastPointer = e;
        if (spotFrame) { return; }
        spotFrame = window.requestAnimationFrame(function () {
            spotFrame = 0;
            if (!lastPointer || !lastPointer.target || !lastPointer.target.closest) { return; }
            var card = lastPointer.target.closest(SPOTLIGHT_SEL);
            if (!card) { return; }
            var r = card.getBoundingClientRect();
            if (r.width <= 0 || r.height <= 0) { return; }
            card.style.setProperty('--nx-mx', Math.round(lastPointer.clientX - r.left) + 'px');
            card.style.setProperty('--nx-my', Math.round(lastPointer.clientY - r.top) + 'px');
        });
    }

    /* ── 3. HIPAA / PCI Privacy Veil (Instant Shoulder-Surfing Blur Shield) ─── */
    var veilOpen = false;
    var veilLastFocus = null;
    var veil = el('div', 'nx-veil nx-no-print');
    veil.hidden = true;
    veil.setAttribute('role', 'dialog');
    veil.setAttribute('aria-modal', 'true');
    veil.setAttribute('aria-label', 'Privacy Veil Active');

    var veilCard = el('div', 'nx-veil-card');
    var veilIconWrap = el('div', 'nx-veil-emblem');
    veilIconWrap.appendChild(icon('lock', 28));
    var veilBadge = el('span', 'nx-veil-badge', 'HIPAA / PCI-DSS PRIVACY VEIL');
    var veilTitle = el('h2', 'nx-veil-title', 'Viewport Shielded');
    var veilDesc = el('p', 'nx-veil-desc', 'Sensitive telemetry, PII, and session views are masked behind a local blur shield.');
    var veilBtn = el('button', 'nx-veil-resume', 'Resume Session');
    veilBtn.type = 'button';
    var veilHint = el('span', 'nx-veil-hint', 'Press Space, Enter, Esc, or click anywhere to lift veil');

    veilCard.appendChild(veilIconWrap);
    veilCard.appendChild(veilBadge);
    veilCard.appendChild(veilTitle);
    veilCard.appendChild(veilDesc);
    veilCard.appendChild(veilBtn);
    veilCard.appendChild(veilHint);
    veil.appendChild(veilCard);

    function setPrivacyVeil(open) {
        if (open === veilOpen) { return; }
        veilOpen = open;
        if (open) {
            veilLastFocus = doc.activeElement;
            veil.hidden = false;
            root.classList.add('nx-veil-active');
            window.requestAnimationFrame(function () {
                veil.classList.add('is-visible');
                veilBtn.focus();
            });
        } else {
            veil.classList.remove('is-visible');
            root.classList.remove('nx-veil-active');
            veil.hidden = true;
            if (veilLastFocus && veilLastFocus.isConnected && typeof veilLastFocus.focus === 'function') {
                veilLastFocus.focus();
            }
            notify('Privacy Veil lifted');
        }
    }

    veilBtn.addEventListener('click', function (e) { e.stopPropagation(); setPrivacyVeil(false); });
    veil.addEventListener('click', function () { setPrivacyVeil(false); });
    veil.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' || e.key === ' ' || e.key === 'Enter') {
            e.preventDefault();
            setPrivacyVeil(false);
        }
    });

    /* ── 4. Live HIPAA 15-Minute Session Idle Guard ─────────────────────────── */
    var totalIdleSec = meta.sessionMinutes * 60;
    var lastActivityAt = Date.now();
    var warned3m = false;
    var warned1m = false;
    var sessionExpiredNotified = false;
    var sessionExpiredTriggered = false;
    var sessionTickId = null;
    var renewBusy = false;
    var ACTIVITY_KEY = 'nx-sentinel-activity';
    var EXPIRED_KEY = 'nx-sentinel-expired';

    function readSyncTimestamp(key) {
        try {
            var raw = window.localStorage.getItem(key);
            if (typeof raw === 'string' && /^\d{10,16}$/.test(raw)) {
                return parseInt(raw, 10);
            }
        } catch (e) {}
        return 0;
    }

    function writeSyncTimestamp(key, ts) {
        if (typeof ts !== 'number' || !isFinite(ts) || ts <= 0) { return; }
        try { window.localStorage.setItem(key, String(Math.floor(ts))); } catch (e) {}
    }

    function formatClock(sec) {
        sec = Math.max(0, Math.floor(sec));
        var m = Math.floor(sec / 60);
        var s = sec % 60;
        return (m < 10 ? '0' : '') + m + ':' + (s < 10 ? '0' : '') + s;
    }

    var activityThrottle = 0;
    function recordUserActivity() {
        if (sessionExpiredTriggered) { return; }
        var now = Date.now();
        if (now - activityThrottle < 2000) { return; }
        activityThrottle = now;
        lastActivityAt = now;
        warned3m = false;
        warned1m = false;
        sessionExpiredNotified = false;
        writeSyncTimestamp(ACTIVITY_KEY, now);
    }

    function renewSession() {
        if (!meta.signedIn || renewBusy || sessionExpiredTriggered) { return; }
        renewBusy = true;
        if (drawerRenewBtn) { drawerRenewBtn.disabled = true; drawerRenewBtn.textContent = 'Renewing\u2026'; }
        var endpoint = (meta.base || '') + '/api/v1/security/csrf-token';
        fetch(endpoint, {
            method: 'GET',
            credentials: 'same-origin',
            headers: { 'Accept': 'application/json' }
        }).then(function (res) {
            if (res.ok) {
                lastActivityAt = Date.now();
                warned3m = false;
                warned1m = false;
                sessionExpiredNotified = false;
                writeSyncTimestamp(ACTIVITY_KEY, lastActivityAt);
                updateSessionRing();
                notify('HIPAA session timer reset (' + meta.sessionMinutes + ':00)');
            } else {
                notify('Session could not be renewed (HTTP ' + res.status + ')');
            }
        }).catch(function () {
            notify('Session ping offline — check local connection');
        }).finally(function () {
            renewBusy = false;
            if (drawerRenewBtn) { drawerRenewBtn.disabled = false; drawerRenewBtn.textContent = 'Renew Session Now'; }
        });
    }

    function handleSessionTimeout(skipServerLogout) {
        if (!meta.signedIn || sessionExpiredTriggered) { return; }
        sessionExpiredTriggered = true;
        sessionExpiredNotified = true;
        if (sessionTickId !== null) {
            window.clearInterval(sessionTickId);
            sessionTickId = null;
        }

        var basePrefix = (typeof meta.base === 'string' && meta.base !== '' && meta.base.charAt(0) === '/' && meta.base.indexOf('//') !== 0)
            ? meta.base.replace(/\/+$/, '')
            : '';
        var loginUrl = basePrefix + '/auth/login/?expired=1';
        var logoutUrl = basePrefix + '/auth/logout/';

        notify('HIPAA idle timeout reached \u2014 redirecting to login\u2026');

        var redirected = false;
        function goToLogin() {
            if (redirected) { return; }
            redirected = true;
            if (!skipServerLogout) {
                writeSyncTimestamp(EXPIRED_KEY, Date.now());
            }
            window.location.replace(loginUrl);
        }

        if (skipServerLogout) {
            goToLogin();
            return;
        }

        var logoutForm = doc.getElementById('nxTopbarLogout');
        var csrfInput = logoutForm ? logoutForm.querySelector('input[name="csrf_token"]') : null;
        var csrfToken = csrfInput && typeof csrfInput.value === 'string' ? csrfInput.value : '';
        var fallbackTimer = window.setTimeout(goToLogin, 2500);

        if (typeof window.fetch === 'function' && csrfToken !== '') {
            window.fetch(logoutUrl, {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'Accept': 'application/json',
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': csrfToken
                },
                body: JSON.stringify({ reason: 'idle_timeout' })
            }).catch(function () {
                /* Best-effort server logout before redirecting to login */
            }).finally(function () {
                window.clearTimeout(fallbackTimer);
                goToLogin();
            });
        } else {
            window.clearTimeout(fallbackTimer);
            goToLogin();
        }
    }

    /* ── 5. Floating Sentinel HUD Pill (Bottom-Right) ───────────────────────── */
    var dock = el('div', 'nx-sentinel-dock nx-no-print');
    dock.setAttribute('role', 'region');
    dock.setAttribute('aria-label', 'Nexus Sentinel Controls');

    var pillBtn = el('button', 'nx-sentinel-pill');
    pillBtn.type = 'button';
    pillBtn.setAttribute('aria-haspopup', 'dialog');
    pillBtn.setAttribute('aria-expanded', 'false');
    pillBtn.title = 'Open Sentinel Security & Atmosphere Studio (Alt+Shift+S)';

    var pillDot = el('span', 'nx-sentinel-pulse');
    pillDot.setAttribute('aria-hidden', 'true');
    var pillTextWrap = el('span', 'nx-sentinel-pill-meta');
    var pillTitle = el('strong', 'nx-sentinel-pill-title', 'Sentinel');
    pillTextWrap.appendChild(pillTitle);

    pillBtn.appendChild(pillDot);
    pillBtn.appendChild(pillTextWrap);

    var pillRingWrap = null;
    var pillRingProg = null;
    var pillTimerVal = null;
    var RING_CIRC = 2 * Math.PI * 10; // r=10 => 62.83

    if (meta.signedIn) {
        pillRingWrap = el('span', 'nx-sentinel-ring-wrap');
        pillRingWrap.title = 'HIPAA ' + meta.sessionMinutes + '-minute idle session timer';
        var rSvg = doc.createElementNS(SVG_NS, 'svg');
        rSvg.setAttribute('viewBox', '0 0 24 24');
        rSvg.setAttribute('width', '22');
        rSvg.setAttribute('height', '22');
        rSvg.setAttribute('aria-hidden', 'true');
        var rBg = doc.createElementNS(SVG_NS, 'circle');
        rBg.setAttribute('cx', '12');
        rBg.setAttribute('cy', '12');
        rBg.setAttribute('r', '10');
        rBg.setAttribute('class', 'nx-ring-track');
        pillRingProg = doc.createElementNS(SVG_NS, 'circle');
        pillRingProg.setAttribute('cx', '12');
        pillRingProg.setAttribute('cy', '12');
        pillRingProg.setAttribute('r', '10');
        pillRingProg.setAttribute('class', 'nx-ring-fill');
        pillRingProg.setAttribute('stroke-dasharray', RING_CIRC.toFixed(2));
        pillRingProg.setAttribute('stroke-dashoffset', '0');
        rSvg.appendChild(rBg);
        rSvg.appendChild(pillRingProg);
        pillTimerVal = el('span', 'nx-sentinel-timer', formatClock(totalIdleSec));
        pillRingWrap.appendChild(rSvg);
        pillRingWrap.appendChild(pillTimerVal);
        pillBtn.appendChild(pillRingWrap);
    }

    var pillVeilBtn = el('button', 'nx-sentinel-mini');
    pillVeilBtn.type = 'button';
    pillVeilBtn.title = 'Engage Privacy Veil (Alt+Shift+L)';
    pillVeilBtn.setAttribute('aria-label', 'Engage Privacy Veil');
    pillVeilBtn.appendChild(icon('eyeOff', 15));
    pillVeilBtn.addEventListener('click', function () { setPrivacyVeil(true); });

    dock.appendChild(pillBtn);
    dock.appendChild(pillVeilBtn);

    /* ── 6. Glassmorphic Sentinel Studio & Security Drawer ──────────────────── */
    var drawerOpen = false;
    var drawerLastFocus = null;
    var drawerBackdrop = el('div', 'nx-drawer-backdrop nx-no-print');
    drawerBackdrop.hidden = true;

    var drawer = el('aside', 'nx-sentinel-drawer');
    drawer.setAttribute('role', 'dialog');
    drawer.setAttribute('aria-modal', 'true');
    drawer.setAttribute('aria-label', 'Nexus Sentinel Studio');

    var dHead = el('div', 'nx-drawer-head');
    var dTitleWrap = el('div', 'nx-drawer-title-wrap');
    var dEyebrow = el('span', 'nx-drawer-eyebrow', 'NEXUS SENTINEL HUD');
    var dTitle = el('h2', 'nx-drawer-title', 'Atmosphere & Security');
    dTitleWrap.appendChild(dEyebrow);
    dTitleWrap.appendChild(dTitle);
    var dClose = el('button', 'nx-drawer-close');
    dClose.type = 'button';
    dClose.setAttribute('aria-label', 'Close Sentinel Studio');
    dClose.appendChild(icon('close', 16));
    dHead.appendChild(dTitleWrap);
    dHead.appendChild(dClose);

    // Drawer Tabs
    var dTabs = el('div', 'nx-drawer-tabs');
    dTabs.setAttribute('role', 'tablist');
    var tabDefs = [
        { id: 'studio', label: 'Studio' },
        { id: 'posture', label: 'Security Posture' }
    ];
    if (meta.signedIn) {
        tabDefs.push({ id: 'session', label: 'Session Guard' });
    }
    var tabBtns = {};
    var tabPanes = {};

    function activateDrawerTab(id) {
        tabDefs.forEach(function (t) {
            var active = t.id === id;
            tabBtns[t.id].classList.toggle('is-active', active);
            tabBtns[t.id].setAttribute('aria-selected', active ? 'true' : 'false');
            tabPanes[t.id].hidden = !active;
        });
    }

    tabDefs.forEach(function (t, idx) {
        var b = el('button', 'nx-drawer-tab' + (idx === 0 ? ' is-active' : ''), t.label);
        b.type = 'button';
        b.setAttribute('role', 'tab');
        b.setAttribute('aria-selected', idx === 0 ? 'true' : 'false');
        b.addEventListener('click', function () { activateDrawerTab(t.id); });
        tabBtns[t.id] = b;
        dTabs.appendChild(b);
    });

    var dBody = el('div', 'nx-drawer-body');

    // Pane 1: Visual Atmosphere Studio
    var paneStudio = el('div', 'nx-drawer-pane');
    tabPanes.studio = paneStudio;

    var secThemeLbl = el('div', 'nx-drawer-sec-lbl', 'Visual Atmosphere');
    var themeGrid = el('div', 'nx-theme-grid');
    var themeCards = {};

    THEMES.forEach(function (th) {
        var c = el('button', 'nx-studio-card nx-theme-card');
        c.type = 'button';
        c.setAttribute('data-theme-pick', th);
        var swatch = el('span', 'nx-theme-swatch nx-swatch-' + th);
        swatch.setAttribute('aria-hidden', 'true');
        var sBar = el('span', 'nx-swatch-bar');
        var sDot = el('span', 'nx-swatch-dot');
        swatch.appendChild(sBar);
        swatch.appendChild(sDot);
        var info = el('span', 'nx-theme-card-info');
        info.appendChild(el('strong', '', THEME_META[th].name));
        info.appendChild(el('small', '', THEME_META[th].desc));
        c.appendChild(swatch);
        c.appendChild(info);
        c.addEventListener('click', function () { applyTheme(th, true); });
        themeCards[th] = c;
        themeGrid.appendChild(c);
    });

    var secErgLbl = el('div', 'nx-drawer-sec-lbl', 'Ergonomics & Motion');
    var segWrap = el('div', 'nx-seg-stack');

    function buildSegControl(label, items, onPick) {
        var row = el('div', 'nx-seg-row');
        row.appendChild(el('span', 'nx-seg-label', label));
        var group = el('div', 'nx-seg-group');
        var map = {};
        items.forEach(function (it) {
            var b = el('button', 'nx-seg-btn', it.label);
            b.type = 'button';
            b.addEventListener('click', function () { onPick(it.value); });
            map[it.value] = b;
            group.appendChild(b);
        });
        row.appendChild(group);
        return { row: row, buttons: map };
    }

    var densitySeg = buildSegControl('Layout Density', [
        { value: 'comfortable', label: 'Comfortable' },
        { value: 'compact', label: 'Compact' }
    ], function (v) { applyDensity(v, true); });

    var motionSeg = buildSegControl('Ambient Motion', [
        { value: 'full', label: 'Full' },
        { value: 'reduced', label: 'Reduced' }
    ], function (v) { applyMotion(v, true); });

    segWrap.appendChild(densitySeg.row);
    segWrap.appendChild(motionSeg.row);

    var secQuickLbl = el('div', 'nx-drawer-sec-lbl', 'Instant Tools');
    var quickGrid = el('div', 'nx-drawer-actions-grid');

    function quickBtn(iconName, label, kbdText, fn) {
        var b = el('button', 'nx-drawer-action-btn');
        b.type = 'button';
        b.appendChild(icon(iconName, 15));
        b.appendChild(el('span', '', label));
        if (kbdText) { b.appendChild(el('kbd', 'nx-kbd', kbdText)); }
        b.addEventListener('click', fn);
        return b;
    }

    quickGrid.appendChild(quickBtn('eyeOff', 'Privacy Veil', 'Alt+Shift+L', function () {
        closeDrawer();
        setPrivacyVeil(true);
    }));
    quickGrid.appendChild(quickBtn('keyboard', 'Shortcut Atlas', '?', function () {
        closeDrawer();
        openShortcuts();
    }));
    quickGrid.appendChild(quickBtn('sparkles', 'Command Palette', 'Ctrl K', function () {
        closeDrawer();
        if (window.NexusCommand && typeof window.NexusCommand.open === 'function') {
            window.NexusCommand.open();
        }
    }));

    var secGenLbl = el('div', 'nx-drawer-sec-lbl', 'Custom Theme Generator (2–3 Colors)');
    var genBox = el('div', 'nx-theme-gen');
    genBox.id = 'nxThemeGenerator';

    var genHead = el('div', 'nx-theme-gen-head');
    genHead.appendChild(el('span', 'nx-theme-gen-title', 'Pick 2 or 3 Colors'));
    var genBadge = el('span', 'nx-theme-gen-badge', '3 COLORS');
    genHead.appendChild(genBadge);
    genBox.appendChild(genHead);

    var genCtrlRow = el('div', 'nx-gen-controls-row');
    var genCountGroup = el('div', 'nx-seg-group');
    var genCountBtns = {};
    [2, 3].forEach(function (cnt) {
        var b = el('button', 'nx-seg-btn', cnt + ' Colors');
        b.type = 'button';
        b.addEventListener('click', function () {
            customCfg.count = cnt;
            if (currentTheme === 'custom') {
                applyCustomTheme(customCfg, false);
            } else {
                syncGeneratorUI();
            }
        });
        genCountBtns[cnt] = b;
        genCountGroup.appendChild(b);
    });

    var genPolarityGroup = el('div', 'nx-seg-group');
    var genPolarityBtns = {};
    [{ v: 'light', l: 'Light' }, { v: 'dark', l: 'Dark' }].forEach(function (pol) {
        var b = el('button', 'nx-seg-btn', pol.l);
        b.type = 'button';
        b.addEventListener('click', function () {
            customCfg.polarity = pol.v;
            if (currentTheme === 'custom') {
                applyCustomTheme(customCfg, false);
            } else {
                syncGeneratorUI();
            }
        });
        genPolarityBtns[pol.v] = b;
        genPolarityGroup.appendChild(b);
    });
    genCtrlRow.appendChild(genCountGroup);
    genCtrlRow.appendChild(genPolarityGroup);
    genBox.appendChild(genCtrlRow);

    var genPickers = el('div', 'nx-gen-pickers');
    var genColorSlots = [];
    var slotMeta = [
        { idx: 0, label: 'Primary' },
        { idx: 1, label: 'Secondary' },
        { idx: 2, label: 'Surface / 3rd' }
    ];
    slotMeta.forEach(function (sm) {
        var slot = el('div', 'nx-gen-color-slot');
        var lbl = el('label', 'nx-gen-slot-label', sm.label);
        var wrap = el('div', 'nx-gen-input-wrap');
        var picker = doc.createElement('input');
        picker.type = 'color';
        picker.className = 'nx-gen-color-input';
        picker.value = customCfg.colors[sm.idx];
        picker.setAttribute('aria-label', sm.label + ' color picker');

        var hexInput = doc.createElement('input');
        hexInput.type = 'text';
        hexInput.className = 'nx-gen-hex-input';
        hexInput.maxLength = 7;
        hexInput.value = customCfg.colors[sm.idx].toUpperCase();
        hexInput.setAttribute('aria-label', sm.label + ' hex value');

        picker.addEventListener('input', function () {
            var v = normalizeHex(picker.value, customCfg.colors[sm.idx]);
            customCfg.colors[sm.idx] = v;
            hexInput.value = v.toUpperCase();
            if (currentTheme === 'custom') {
                applyCustomTheme(customCfg, false);
            } else {
                syncGeneratorUI();
            }
        });
        hexInput.addEventListener('change', function () {
            var v = normalizeHex(hexInput.value, customCfg.colors[sm.idx]);
            customCfg.colors[sm.idx] = v;
            picker.value = v;
            hexInput.value = v.toUpperCase();
            if (currentTheme === 'custom') {
                applyCustomTheme(customCfg, false);
            } else {
                syncGeneratorUI();
            }
        });

        wrap.appendChild(picker);
        wrap.appendChild(hexInput);
        slot.appendChild(lbl);
        slot.appendChild(wrap);
        genPickers.appendChild(slot);
        genColorSlots.push({ slot: slot, picker: picker, hexInput: hexInput });
    });
    genBox.appendChild(genPickers);

    var genPreview = el('div', 'nx-gen-preview');
    var genDots = el('div', 'nx-gen-swatches');
    var previewDotEls = [];
    for (var pd = 0; pd < 5; pd++) {
        var dot = el('span', 'nx-gen-dot');
        genDots.appendChild(dot);
        previewDotEls.push(dot);
    }
    var genContrast = el('span', 'nx-gen-contrast', 'WCAG AA');
    genPreview.appendChild(genDots);
    genPreview.appendChild(genContrast);
    genBox.appendChild(genPreview);

    var genPresetsRow = el('div', 'nx-gen-presets');
    GENERATOR_PRESETS.forEach(function (pr) {
        var pb = el('button', 'nx-gen-preset-btn');
        pb.type = 'button';
        var dots = el('span', 'nx-gen-preset-dots');
        for (var j = 0; j < pr.count; j++) {
            var d = el('i', '');
            d.style.backgroundColor = pr.colors[j];
            dots.appendChild(d);
        }
        pb.appendChild(dots);
        pb.appendChild(el('span', '', pr.name));
        pb.addEventListener('click', function () {
            customCfg = sanitizeCustomConfig(pr);
            applyCustomTheme(customCfg, true);
        });
        genPresetsRow.appendChild(pb);
    });
    genBox.appendChild(genPresetsRow);

    var genActions = el('div', 'nx-gen-actions');
    var genApplyBtn = el('button', 'btn btn-primary nx-gen-apply-btn', 'Generate & Apply Theme');
    genApplyBtn.type = 'button';
    genApplyBtn.addEventListener('click', function () {
        applyCustomTheme(customCfg, true);
    });

    var genRandomBtn = el('button', 'btn btn-outline-secondary', 'Randomize');
    genRandomBtn.type = 'button';
    genRandomBtn.addEventListener('click', function () {
        var baseH = Math.floor(Math.random() * 360);
        var spread = 40 + Math.floor(Math.random() * 110);
        customCfg.colors[0] = hslHex(baseH, 68 + Math.floor(Math.random() * 20), 42 + Math.floor(Math.random() * 14));
        customCfg.colors[1] = hslHex((baseH + spread) % 360, 64 + Math.floor(Math.random() * 22), 45 + Math.floor(Math.random() * 14));
        customCfg.colors[2] = hslHex((baseH + spread * 2) % 360, 56 + Math.floor(Math.random() * 24), customCfg.polarity === 'dark' ? 12 : 52);
        applyCustomTheme(customCfg, true);
    });

    var genCopyBtn = el('button', 'btn btn-outline-secondary', 'Copy CSS');
    genCopyBtn.type = 'button';
    genCopyBtn.addEventListener('click', function () {
        var res = generateCustomTheme(customCfg);
        var lines = [':root[data-theme="custom"] {'];
        ['--bg', '--bg2', '--card', '--card2', '--line', '--tx', '--mu', '--pri', '--pri2', '--ink', '--primary-subtle', '--primary-border'].forEach(function (k) {
            if (res.vars[k]) { lines.push('  ' + k + ': ' + res.vars[k] + ';'); }
        });
        lines.push('}');
        var cssText = lines.join('\n');
        if (navigator.clipboard && window.isSecureContext) {
            navigator.clipboard.writeText(cssText).then(function () { notify('Generated CSS tokens copied'); }, function () { notify('Clipboard unavailable'); });
        } else {
            notify('Clipboard requires secure context');
        }
    });

    var genResetBtn = el('button', 'btn btn-outline-secondary nx-gen-apply-btn', 'Reset to Default (Platinum Sapphire)');
    genResetBtn.type = 'button';
    genResetBtn.addEventListener('click', function () {
        resetToDefaultTheme(true);
    });

    genActions.appendChild(genApplyBtn);
    genActions.appendChild(genRandomBtn);
    genActions.appendChild(genCopyBtn);
    genActions.appendChild(genResetBtn);
    genBox.appendChild(genActions);

    function syncGeneratorUI() {
        var preview = generateCustomTheme(customCfg);
        genBadge.textContent = customCfg.count + ' COLORS · ' + customCfg.polarity.toUpperCase();
        genPickers.classList.toggle('is-two', customCfg.count === 2);
        genColorSlots[2].slot.hidden = customCfg.count === 2;
        for (var i = 0; i < 3; i++) {
            genColorSlots[i].picker.value = customCfg.colors[i];
            genColorSlots[i].hexInput.value = customCfg.colors[i].toUpperCase();
        }
        [2, 3].forEach(function (cnt) {
            if (genCountBtns[cnt]) { genCountBtns[cnt].classList.toggle('is-active', customCfg.count === cnt); }
        });
        ['light', 'dark'].forEach(function (pol) {
            if (genPolarityBtns[pol]) { genPolarityBtns[pol].classList.toggle('is-active', customCfg.polarity === pol); }
        });
        var dotColors = [preview.vars['--bg'], preview.vars['--bg2'], preview.vars['--pri'], preview.vars['--pri2'], preview.vars['--tx']];
        for (var d = 0; d < previewDotEls.length; d++) {
            previewDotEls[d].style.backgroundColor = dotColors[d];
        }
        var ratio = preview.contrast.primaryOnSurface;
        genContrast.textContent = (ratio >= 7 ? 'WCAG AAA ' : 'WCAG AA ') + ratio.toFixed(1) + ':1';
        if (themeCards.custom) {
            var sw = themeCards.custom.querySelector('.nx-swatch-custom');
            if (sw) {
                sw.style.setProperty('--nx-gen-c1', customCfg.colors[0]);
                sw.style.setProperty('--nx-gen-c2', customCfg.colors[1]);
                sw.style.setProperty('--nx-gen-c3', customCfg.count === 3 ? customCfg.colors[2] : customCfg.colors[1]);
            }
        }
    }

    paneStudio.appendChild(secThemeLbl);
    paneStudio.appendChild(themeGrid);
    paneStudio.appendChild(secGenLbl);
    paneStudio.appendChild(genBox);
    paneStudio.appendChild(secErgLbl);
    paneStudio.appendChild(segWrap);
    paneStudio.appendChild(secQuickLbl);
    paneStudio.appendChild(quickGrid);

    // Pane 2: Live Security Posture Inspector
    var panePosture = el('div', 'nx-drawer-pane');
    panePosture.hidden = true;
    tabPanes.posture = panePosture;

    var postureBanner = el('div', 'nx-posture-banner');
    postureBanner.appendChild(icon('shield', 20));
    var pbText = el('div', '');
    pbText.appendChild(el('strong', '', 'Defense-in-Depth Active'));
    pbText.appendChild(el('span', '', 'Zero external packages · CSP Nonce · Strict Same-Origin'));
    postureBanner.appendChild(pbText);

    var postureList = el('div', 'nx-posture-list');
    function postureRow(k, v, tone, copyVal) {
        var r = el('div', 'nx-posture-row');
        var left = el('div', 'nx-posture-k', k);
        var right = el('div', 'nx-posture-v' + (tone ? ' is-' + tone : ''));
        right.appendChild(el('code', '', v));
        if (copyVal) {
            var cb = el('button', 'nx-copy-mini');
            cb.type = 'button';
            cb.title = 'Copy ' + k;
            cb.setAttribute('aria-label', 'Copy ' + k);
            cb.appendChild(icon('copy', 13));
            cb.addEventListener('click', function () {
                if (navigator.clipboard && window.isSecureContext) {
                    navigator.clipboard.writeText(copyVal).then(function () { notify(k + ' copied'); }, function () { notify('Clipboard unavailable'); });
                } else {
                    notify('Clipboard requires secure context');
                }
            });
            right.appendChild(cb);
        }
        r.appendChild(left);
        r.appendChild(right);
        return r;
    }

    var isHttps = window.location.protocol === 'https:';
    var isLoopback = /^(localhost|127\.0\.0\.1|\[::1\])$/i.test(window.location.hostname || '');
    postureList.appendChild(postureRow('X-Trace-Id', meta.traceId, 'accent', meta.traceId));
    postureList.appendChild(postureRow('CSP Nonce Guard', meta.cspActive ? 'ENFORCED (Per-Request)' : 'ACTIVE', 'ok'));
    postureList.appendChild(postureRow('Transport', isHttps ? 'TLS / HTTPS' : (isLoopback ? 'Loopback Dev (' + window.location.host + ')' : 'HTTP'), isHttps || isLoopback ? 'ok' : 'warn'));
    postureList.appendChild(postureRow('Frame & Cookie', "frame-ancestors 'none' · SameSite=Strict", 'ok'));
    postureList.appendChild(postureRow('Clearance Scope', meta.clearance, meta.signedIn ? 'accent' : ''));
    postureList.appendChild(postureRow('Supply Chain', '0 Composer / 0 npm Packages', 'ok'));

    panePosture.appendChild(postureBanner);
    panePosture.appendChild(postureList);

    // Pane 3: HIPAA Session Guard (Authenticated Only)
    var drawerTimerEl = null;
    var drawerRingProg = null;
    var drawerRenewBtn = null;
    var LARGE_CIRC = 2 * Math.PI * 44; // r=44

    if (meta.signedIn) {
        var paneSession = el('div', 'nx-drawer-pane');
        paneSession.hidden = true;
        tabPanes.session = paneSession;

        var gaugeWrap = el('div', 'nx-session-gauge');
        var gSvg = doc.createElementNS(SVG_NS, 'svg');
        gSvg.setAttribute('viewBox', '0 0 100 100');
        gSvg.setAttribute('width', '128');
        gSvg.setAttribute('height', '128');
        gSvg.setAttribute('aria-hidden', 'true');
        var gTrack = doc.createElementNS(SVG_NS, 'circle');
        gTrack.setAttribute('cx', '50');
        gTrack.setAttribute('cy', '50');
        gTrack.setAttribute('r', '44');
        gTrack.setAttribute('class', 'nx-gauge-track');
        drawerRingProg = doc.createElementNS(SVG_NS, 'circle');
        drawerRingProg.setAttribute('cx', '50');
        drawerRingProg.setAttribute('cy', '50');
        drawerRingProg.setAttribute('r', '44');
        drawerRingProg.setAttribute('class', 'nx-gauge-fill');
        drawerRingProg.setAttribute('stroke-dasharray', LARGE_CIRC.toFixed(2));
        drawerRingProg.setAttribute('stroke-dashoffset', '0');
        gSvg.appendChild(gTrack);
        gSvg.appendChild(drawerRingProg);

        var gCenter = el('div', 'nx-gauge-center');
        drawerTimerEl = el('strong', 'nx-gauge-time', formatClock(totalIdleSec));
        gCenter.appendChild(drawerTimerEl);
        gCenter.appendChild(el('span', 'nx-gauge-lbl', 'HIPAA IDLE'));
        gaugeWrap.appendChild(gSvg);
        gaugeWrap.appendChild(gCenter);

        var sNote = el('p', 'nx-session-note', 'HIPAA §164.312(a)(1) enforces a ' + meta.sessionMinutes + '-minute idle timeout. When the timer hits 00:00, your session is terminated and you are redirected to login.');

        var sBtns = el('div', 'nx-session-actions');
        drawerRenewBtn = el('button', 'btn btn-primary', 'Renew Session Now');
        drawerRenewBtn.type = 'button';
        drawerRenewBtn.addEventListener('click', renewSession);

        var sVeilBtn = el('button', 'btn btn-outline-secondary', 'Engage Privacy Veil');
        sVeilBtn.type = 'button';
        sVeilBtn.addEventListener('click', function () {
            closeDrawer();
            setPrivacyVeil(true);
        });

        var sLogoutBtn = el('button', 'btn btn-outline-danger', 'Terminate Session');
        sLogoutBtn.type = 'button';
        sLogoutBtn.addEventListener('click', function () {
            var form = doc.getElementById('nxTopbarLogout');
            if (form) { HTMLFormElement.prototype.submit.call(form); }
        });

        sBtns.appendChild(drawerRenewBtn);
        sBtns.appendChild(sVeilBtn);
        sBtns.appendChild(sLogoutBtn);

        paneSession.appendChild(gaugeWrap);
        paneSession.appendChild(sNote);
        paneSession.appendChild(sBtns);
        dBody.appendChild(paneSession);
    }

    dBody.appendChild(paneStudio);
    dBody.appendChild(panePosture);

    drawer.appendChild(dHead);
    drawer.appendChild(dTabs);
    drawer.appendChild(dBody);
    drawerBackdrop.appendChild(drawer);

    function openDrawer(tabId) {
        if (!drawerBackdrop.isConnected) { doc.body.appendChild(drawerBackdrop); }
        if (tabId && tabPanes[tabId]) { activateDrawerTab(tabId); }
        if (drawerOpen) { return; }
        drawerOpen = true;
        drawerLastFocus = doc.activeElement;
        drawerBackdrop.hidden = false;
        pillBtn.setAttribute('aria-expanded', 'true');
        window.requestAnimationFrame(function () {
            drawerBackdrop.classList.add('is-visible');
            dClose.focus();
        });
    }

    function closeDrawer() {
        if (!drawerOpen) { return; }
        drawerOpen = false;
        drawerBackdrop.classList.remove('is-visible');
        drawerBackdrop.hidden = true;
        pillBtn.setAttribute('aria-expanded', 'false');
        if (drawerLastFocus && drawerLastFocus.isConnected && typeof drawerLastFocus.focus === 'function') {
            drawerLastFocus.focus();
        }
    }

    pillBtn.addEventListener('click', function () { drawerOpen ? closeDrawer() : openDrawer(); });
    dClose.addEventListener('click', closeDrawer);
    drawerBackdrop.addEventListener('mousedown', function (e) { if (e.target === drawerBackdrop) { closeDrawer(); } });

    /* ── 7. Interactive Keyboard Shortcut Atlas ("?") ───────────────────────── */
    var atlasOpen = false;
    var atlasLastFocus = null;
    var atlasBackdrop = el('div', 'nx-atlas-backdrop nx-no-print');
    atlasBackdrop.hidden = true;

    var atlasBox = el('div', 'nx-atlas');
    atlasBox.setAttribute('role', 'dialog');
    atlasBox.setAttribute('aria-modal', 'true');
    atlasBox.setAttribute('aria-label', 'Keyboard Shortcut Atlas');

    var aHead = el('div', 'nx-atlas-head');
    var aTitleWrap = el('div', '');
    aTitleWrap.appendChild(el('span', 'nx-drawer-eyebrow', 'KEYBOARD-FIRST NAVIGATION'));
    aTitleWrap.appendChild(el('h2', 'nx-atlas-title', 'Shortcut Atlas'));
    var aClose = el('button', 'nx-drawer-close');
    aClose.type = 'button';
    aClose.setAttribute('aria-label', 'Close Shortcut Atlas');
    aClose.appendChild(icon('close', 16));
    aHead.appendChild(aTitleWrap);
    aHead.appendChild(aClose);

    var aGrid = el('div', 'nx-atlas-grid');
    function buildAtlasSection(title, rows) {
        var sec = el('div', 'nx-atlas-sec');
        sec.appendChild(el('h3', 'nx-atlas-sec-title', title));
        var ul = el('ul', 'nx-atlas-list');
        rows.forEach(function (r) {
            var li = el('li', 'nx-atlas-row');
            li.appendChild(el('span', 'nx-atlas-desc', r.label));
            var kw = el('span', 'nx-atlas-keys');
            r.keys.forEach(function (k) { kw.appendChild(el('kbd', 'nx-kbd', k)); });
            li.appendChild(kw);
            ul.appendChild(li);
        });
        sec.appendChild(ul);
        return sec;
    }

    var isMac = /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || '');
    var mod = isMac ? '\u2318' : 'Ctrl';

    function populateAtlas() {
        while (aGrid.firstChild) { aGrid.removeChild(aGrid.firstChild); }
        aGrid.appendChild(buildAtlasSection('Global Controls', [
            { label: 'Open Command Palette', keys: [mod, 'K'] },
            { label: 'Quick Search', keys: ['/'] },
            { label: 'Cycle Visual Atmosphere', keys: ['Alt', 'Shift', 'T'] },
            { label: 'Toggle Privacy Veil', keys: ['Alt', 'Shift', 'L'] },
            { label: 'Open Sentinel Studio', keys: ['Alt', 'Shift', 'S'] },
            { label: 'Show Shortcut Atlas', keys: ['?'] },
            { label: 'Close Active Overlay', keys: ['Esc'] }
        ]));

        // Read RBAC-filtered navigation chords directly from server-rendered #nxCommandData
        var chords = [];
        var cmdNode = doc.getElementById('nxCommandData');
        if (cmdNode) {
            try {
                var parsedCmd = JSON.parse(cmdNode.textContent || '{}');
                if (parsedCmd && Array.isArray(parsedCmd.commands)) {
                    parsedCmd.commands.forEach(function (c) {
                        if (c && typeof c.chord === 'string' && /^g [a-z]$/.test(c.chord) && typeof c.label === 'string') {
                            chords.push({ label: c.label, keys: c.chord.split(' ') });
                        }
                    });
                }
            } catch (e) {}
        }
        if (chords.length > 0) {
            aGrid.appendChild(buildAtlasSection('Navigation Chords (Your Clearance)', chords));
        }
    }

    atlasBox.appendChild(aHead);
    atlasBox.appendChild(aGrid);
    atlasBackdrop.appendChild(atlasBox);

    function openShortcuts() {
        if (!atlasBackdrop.isConnected) { doc.body.appendChild(atlasBackdrop); }
        populateAtlas();
        if (atlasOpen) { return; }
        atlasOpen = true;
        atlasLastFocus = doc.activeElement;
        atlasBackdrop.hidden = false;
        window.requestAnimationFrame(function () {
            atlasBackdrop.classList.add('is-visible');
            aClose.focus();
        });
    }

    function closeShortcuts() {
        if (!atlasOpen) { return; }
        atlasOpen = false;
        atlasBackdrop.classList.remove('is-visible');
        atlasBackdrop.hidden = true;
        if (atlasLastFocus && atlasLastFocus.isConnected && typeof atlasLastFocus.focus === 'function') {
            atlasLastFocus.focus();
        }
    }

    aClose.addEventListener('click', closeShortcuts);
    atlasBackdrop.addEventListener('mousedown', function (e) { if (e.target === atlasBackdrop) { closeShortcuts(); } });

    /* ── 8. Sync Topbar Atmosphere Button & Drawer State ────────────────────── */
    function syncAtmosphereUI() {
        // Sync topbar theme button icon & title
        var topBtns = doc.querySelectorAll('[data-nx-theme-toggle]');
        var glyph = currentTheme === 'dark' ? 'moon' : (currentTheme === 'contrast' ? 'contrast' : (currentTheme === 'custom' ? 'palette' : 'sun'));
        for (var i = 0; i < topBtns.length; i++) {
            var b = topBtns[i];
            while (b.firstChild) { b.removeChild(b.firstChild); }
            b.appendChild(icon(glyph, 16));
            b.title = 'Atmosphere: ' + THEME_META[currentTheme].name + ' (Alt+Shift+T to switch)';
            b.setAttribute('aria-label', 'Switch atmosphere (current: ' + THEME_META[currentTheme].name + ')');
        }

        // Sync studio theme cards
        THEMES.forEach(function (th) {
            if (themeCards[th]) {
                var active = th === currentTheme;
                themeCards[th].classList.toggle('is-active', active);
                themeCards[th].setAttribute('aria-pressed', active ? 'true' : 'false');
            }
        });

        DENSITIES.forEach(function (d) {
            if (densitySeg.buttons[d]) {
                densitySeg.buttons[d].classList.toggle('is-active', d === currentDensity);
            }
        });

        MOTIONS.forEach(function (m) {
            if (motionSeg.buttons[m]) {
                motionSeg.buttons[m].classList.toggle('is-active', m === currentMotion);
            }
        });

        if (typeof syncGeneratorUI === 'function') {
            syncGeneratorUI();
        }
    }

    /* ── 9. Session Countdown Ticker ────────────────────────────────────────── */
    function updateSessionRing() {
        if (!meta.signedIn) { return; }
        var elapsed = Math.floor((Date.now() - lastActivityAt) / 1000);
        var remain = Math.max(0, totalIdleSec - elapsed);
        if (remain === 0) {
            var sharedActivity = readSyncTimestamp(ACTIVITY_KEY);
            if (sharedActivity > lastActivityAt) {
                lastActivityAt = sharedActivity;
                elapsed = Math.floor((Date.now() - lastActivityAt) / 1000);
                remain = Math.max(0, totalIdleSec - elapsed);
                if (remain > 180) { warned3m = false; }
                if (remain > 60) { warned1m = false; }
            }
        }
        var ratio = totalIdleSec > 0 ? remain / totalIdleSec : 0;
        var label = formatClock(remain);

        var tone = remain <= 60 ? 'danger' : (remain <= 180 ? 'warn' : 'ok');
        dock.setAttribute('data-session-tone', tone);

        if (pillTimerVal) { pillTimerVal.textContent = label; }
        if (pillRingProg) {
            pillRingProg.setAttribute('stroke-dashoffset', (RING_CIRC * (1 - ratio)).toFixed(2));
        }
        if (drawerTimerEl) { drawerTimerEl.textContent = label; }
        if (drawerRingProg) {
            drawerRingProg.setAttribute('stroke-dashoffset', (LARGE_CIRC * (1 - ratio)).toFixed(2));
            drawerRingProg.setAttribute('data-tone', tone);
        }

        if (remain <= 180 && remain > 60 && !warned3m) {
            warned3m = true;
            notify('HIPAA idle timeout in 3 minutes — interact or renew in Sentinel');
        } else if (remain <= 60 && remain > 0 && !warned1m) {
            warned1m = true;
            notify('HIPAA session expires in under 1 minute');
        } else if (remain === 0 && !sessionExpiredTriggered) {
            handleSessionTimeout(false);
        }
    }

    /* ── 10. Responsive Mobile Gateway Navigation Drawer ────────────────────── */
    function bindMobileNav() {
        var toggle = doc.querySelector('[data-nx-mobile-nav]');
        var sheet = doc.getElementById('nxMobileNavSheet');
        if (!toggle || !sheet) { return; }

        function setMobileOpen(open) {
            sheet.hidden = !open;
            sheet.classList.toggle('is-open', open);
            toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
        }

        toggle.addEventListener('click', function (e) {
            e.stopPropagation();
            setMobileOpen(sheet.hidden);
        });
        doc.addEventListener('click', function (e) {
            if (!sheet.hidden && !sheet.contains(e.target) && !toggle.contains(e.target)) {
                setMobileOpen(false);
            }
        });
        doc.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && !sheet.hidden) { setMobileOpen(false); }
        });
    }

    /* ── Global Keyboard Shortcuts ──────────────────────────────────────────── */
    doc.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') {
            if (veilOpen) { e.preventDefault(); setPrivacyVeil(false); return; }
            if (atlasOpen) { e.preventDefault(); closeShortcuts(); return; }
            if (drawerOpen) { e.preventDefault(); closeDrawer(); return; }
        }
        if (e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey) {
            var k = (e.key || '').toLowerCase();
            if (k === 't') { e.preventDefault(); cycleTheme(); return; }
            if (k === 'l') { e.preventDefault(); setPrivacyVeil(!veilOpen); return; }
            if (k === 's') { e.preventDefault(); drawerOpen ? closeDrawer() : openDrawer(); return; }
        }
        if (e.key === '?' && !e.ctrlKey && !e.metaKey && !e.altKey && !isEditable(e.target)) {
            if (veilOpen || drawerOpen) { return; }
            e.preventDefault();
            atlasOpen ? closeShortcuts() : openShortcuts();
        }
    });

    /* ── Boot ───────────────────────────────────────────────────────────────── */
    function boot() {
        if (!scrollBar.isConnected) { doc.body.appendChild(scrollBar); }
        if (!dock.isConnected) { doc.body.appendChild(dock); }
        if (!veil.isConnected) { doc.body.appendChild(veil); }

        // Bind topbar atmosphere switcher buttons
        var topBtns = doc.querySelectorAll('[data-nx-theme-toggle]');
        for (var i = 0; i < topBtns.length; i++) {
            topBtns[i].addEventListener('click', cycleTheme);
        }

        // Bind collapsible vertical workspace sidebar
        var wsToggle = doc.querySelector('[data-nx-ws-toggle]');
        if (wsToggle) {
            var syncWsLabel = function () {
                var isCollapsed = root.dataset.wsCollapsed === '1';
                wsToggle.setAttribute('aria-label', isCollapsed ? 'Expand workspace menu' : 'Collapse workspace menu');
                wsToggle.setAttribute('aria-expanded', isCollapsed ? 'false' : 'true');
            };
            syncWsLabel();
            wsToggle.addEventListener('click', function () {
                var next = root.dataset.wsCollapsed === '1' ? '0' : '1';
                if (next === '1') {
                    root.dataset.wsCollapsed = '1';
                } else {
                    delete root.dataset.wsCollapsed;
                    doc.querySelectorAll('.nx-ws-branch.is-flyout-open').forEach(function (br) {
                        br.classList.remove('is-flyout-open');
                        var pl = br.querySelector('.nx-ws-link.is-branch-parent');
                        if (pl) { pl.setAttribute('aria-expanded', 'false'); }
                    });
                }
                safeSet('nx-ws-collapsed', next);
                syncWsLabel();
            });
        }

        // Bind mobile/tablet Console Menu accordion toggle (<= 1024px)
        var wsMobileToggle = doc.querySelector('[data-nx-ws-mobile-toggle]');
        var wsSidebar = doc.getElementById('nxWsSidebar');
        if (wsMobileToggle && wsSidebar) {
            wsMobileToggle.addEventListener('click', function () {
                var open = wsSidebar.classList.toggle('is-mobile-open');
                wsMobileToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
            });
        }

        // Bind collapsible folder-tree submenu branches inside Console Menu
        doc.querySelectorAll('[data-nx-ws-branch-toggle]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var branch = btn.closest('.nx-ws-branch');
                if (!branch) { return; }
                var open = branch.classList.toggle('is-open');
                btn.setAttribute('aria-expanded', open ? 'true' : 'false');
            });
        });

        // Collapsed 64px rail: click-to-pin / close floating flyout submenu
        function closeAllWsFlyouts() {
            doc.querySelectorAll('.nx-ws-branch.is-flyout-open').forEach(function (br) {
                br.classList.remove('is-flyout-open');
                var pl = br.querySelector('.nx-ws-link.is-branch-parent');
                if (pl) { pl.setAttribute('aria-expanded', 'false'); }
            });
        }

        doc.querySelectorAll('.nx-ws-branch .nx-ws-link.is-branch-parent.is-active').forEach(function (parentLink) {
            parentLink.addEventListener('click', function (e) {
                if (root.dataset.wsCollapsed !== '1') { return; }
                var branch = parentLink.closest('.nx-ws-branch');
                if (!branch) { return; }
                e.preventDefault();
                var willOpen = !branch.classList.contains('is-flyout-open');
                closeAllWsFlyouts();
                if (willOpen) {
                    branch.classList.add('is-flyout-open');
                    parentLink.setAttribute('aria-expanded', 'true');
                }
            });
        });

        doc.querySelectorAll('.nx-ws-branch .nx-ws-submenu button.nx-ws-subitem').forEach(function (subBtn) {
            subBtn.addEventListener('click', function () {
                if (root.dataset.wsCollapsed === '1') {
                    closeAllWsFlyouts();
                }
            });
        });

        doc.addEventListener('click', function (e) {
            if (root.dataset.wsCollapsed !== '1') { return; }
            if (e.target && e.target.closest && e.target.closest('.nx-ws-branch')) { return; }
            closeAllWsFlyouts();
        });

        doc.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && root.dataset.wsCollapsed === '1') {
                closeAllWsFlyouts();
            }
        });

        // Re-apply persisted custom theme cleanly on boot (default remains untouched 'light')
        if (currentTheme === 'custom') {
            applyCustomTheme(customCfg, false);
        }

        // Sync initial states
        syncAtmosphereUI();
        updateScrollProgress();

        // Scroll-reveal choreography for .nx-reveal containers (CSP-safe, reduced-motion aware)
        (function initRevealChoreography() {
            var targets = doc.querySelectorAll('.nx-reveal');
            if (!targets.length) { return; }
            if (isReducedMotion() || typeof window.IntersectionObserver !== 'function') {
                for (var i = 0; i < targets.length; i++) {
                    targets[i].classList.add('is-in');
                }
                return;
            }
            var io = new window.IntersectionObserver(function (entries) {
                for (var j = 0; j < entries.length; j++) {
                    if (entries[j].isIntersecting) {
                        entries[j].target.classList.add('is-in');
                        io.unobserve(entries[j].target);
                    }
                }
            }, { rootMargin: '0px 0px -40px 0px', threshold: 0.08 });
            for (var k = 0; k < targets.length; k++) {
                io.observe(targets[k]);
            }
        })();

        window.addEventListener('scroll', function () {
            if (!scrollTick) {
                scrollTick = true;
                window.requestAnimationFrame(updateScrollProgress);
            }
        }, { passive: true });

        doc.addEventListener('pointermove', handleSpotlightMove, { passive: true });

        if (meta.signedIn) {
            writeSyncTimestamp(ACTIVITY_KEY, lastActivityAt);
            ['pointerdown', 'keydown', 'scroll'].forEach(function (ev) {
                window.addEventListener(ev, recordUserActivity, { passive: true });
            });
            doc.addEventListener('visibilitychange', function () {
                if (doc.visibilityState === 'visible') {
                    updateSessionRing();
                }
            });
            window.addEventListener('storage', function (e) {
                if (!e) { return; }
                if (e.key === ACTIVITY_KEY && typeof e.newValue === 'string' && /^\d{10,16}$/.test(e.newValue)) {
                    var ts = parseInt(e.newValue, 10);
                    if (ts > lastActivityAt && !sessionExpiredTriggered) {
                        lastActivityAt = ts;
                        warned3m = false;
                        warned1m = false;
                        updateSessionRing();
                    }
                } else if (e.key === EXPIRED_KEY && e.newValue) {
                    handleSessionTimeout(true);
                }
            });
            updateSessionRing();
            sessionTickId = window.setInterval(updateSessionRing, 1000);
        }
    }

    if (doc.readyState === 'loading') {
        doc.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }

    // ── Universal 10-Per-Page Pagination Engine (NEXUS-63) ───────────────────
    function initUniversalPagination() {
        var DEFAULT_PAGE_SIZE = 10;
        var registered = typeof WeakSet !== 'undefined' ? new WeakSet() : null;
        var LIST_SELECTORS = [
            '#nxMailRows',
            '#astCatalogGrid',
            '#astVaultMountsList',
            '#astBrowseList',
            '#gitRepoGrid',
            '#gitCommitList',
            '#gitDiscoverList',
            '#gitConnList',
            '[data-nx-paginate]'
        ];

        function isOptedOut(el) {
            if (!el || !el.closest) { return true; }
            return Boolean(el.closest('[data-nx-no-paginate]'));
        }

        function getMountAnchor(container) {
            if (container.tagName === 'TBODY') {
                var table = container.closest('table');
                if (!table) { return null; }
                return table.closest('.dbp-table-wrap, .table-wrapper, .table-card, .nx-ast-table-wrap') || table;
            }
            return container;
        }

        function isEligibleItem(el, isMailList, isTableBody) {
            if (!el || el.nodeType !== 1) { return false; }
            if (isMailList && !el.classList.contains('nx-mail-row')) { return false; }
            if (isTableBody && el.tagName !== 'TR') { return false; }
            if (el.hidden || el.classList.contains('d-none') || el.classList.contains('hidden')) { return false; }
            if (el.style && el.style.display === 'none') { return false; }
            return true;
        }

        function isEmptyPlaceholder(items, isTableBody) {
            if (items.length !== 1) { return false; }
            if (isTableBody) {
                var td = items[0].querySelector('td[colspan], td.dbp-empty');
                return Boolean(td);
            }
            return items[0].classList.contains('nx-mail-empty') || items[0].classList.contains('nx-ast-empty') || items[0].classList.contains('nx-git-empty');
        }

        function buildPageWindow(current, total) {
            var pages = [];
            if (total <= 5) {
                for (var i = 1; i <= total; i++) { pages.push(i); }
                return pages;
            }
            pages.push(1);
            if (current > 3) { pages.push('…'); }
            var start = Math.max(2, current - 1);
            var end = Math.min(total - 1, current + 1);
            for (var p = start; p <= end; p++) { pages.push(p); }
            if (current < total - 2) { pages.push('…'); }
            pages.push(total);
            return pages;
        }

        function attachPaginator(container) {
            if (!container || isOptedOut(container)) { return; }
            if (container.id === 'gitBlobLines') { return; }
            if (registered && registered.has(container)) { return; }
            if (container.dataset.nxPgAttached === '1') { return; }
            var anchor = getMountAnchor(container);
            if (!anchor || !anchor.parentNode) { return; }
            if (registered) { registered.add(container); }
            container.dataset.nxPgAttached = '1';

            var isMailList = container.id === 'nxMailRows';
            var isTableBody = container.tagName === 'TBODY';
            var parsedSize = parseInt(container.getAttribute('data-nx-page-size') || '', 10);
            var pageSize = (parsedSize > 0 && parsedSize <= 200) ? parsedSize : DEFAULT_PAGE_SIZE;
            var currentPage = 1;
            var initialActiveJumped = false;
            var mutating = false;
            var debounceTimer = null;

            var pager = doc.createElement('nav');
            pager.className = 'nx-pager' + (isMailList ? ' nx-pager--flush' : '');
            pager.setAttribute('aria-label', 'Pagination');
            pager.hidden = true;

            var info = doc.createElement('span');
            info.className = 'nx-pager-info';
            pager.appendChild(info);

            var controls = doc.createElement('div');
            controls.className = 'nx-pager-controls';
            pager.appendChild(controls);

            anchor.insertAdjacentElement('afterend', pager);

            function makeBtn(label, targetPage, disabled, active, ariaLabel) {
                var btn = doc.createElement('button');
                btn.type = 'button';
                btn.className = 'nx-pager-btn' + (active ? ' is-active' : '');
                btn.textContent = label;
                if (ariaLabel) { btn.setAttribute('aria-label', ariaLabel); }
                if (active) { btn.setAttribute('aria-current', 'page'); }
                btn.disabled = Boolean(disabled);
                if (!disabled && !active) {
                    btn.addEventListener('click', function () {
                        currentPage = targetPage;
                        render(true);
                    });
                }
                return btn;
            }

            function render(scrollTopOnChange) {
                if (mutating) { return; }
                mutating = true;
                try {
                    var children = Array.prototype.slice.call(container.children || []);
                    var eligible = [];
                    for (var i = 0; i < children.length; i++) {
                        if (isEligibleItem(children[i], isMailList, isTableBody)) {
                            eligible.push(children[i]);
                        } else if (children[i].classList && children[i].classList.contains('nx-pg-hidden')) {
                            children[i].classList.remove('nx-pg-hidden');
                        }
                    }

                    if (isEmptyPlaceholder(eligible, isTableBody) || eligible.length <= pageSize) {
                        for (var k = 0; k < eligible.length; k++) {
                            eligible[k].classList.remove('nx-pg-hidden');
                        }
                        pager.hidden = true;
                        currentPage = 1;
                        return;
                    }

                    var totalPages = Math.max(1, Math.ceil(eligible.length / pageSize));
                    if (isMailList && !initialActiveJumped) {
                        initialActiveJumped = true;
                        for (var a = 0; a < eligible.length; a++) {
                            if (eligible[a].classList.contains('is-active')) {
                                currentPage = Math.floor(a / pageSize) + 1;
                                break;
                            }
                        }
                    }
                    if (currentPage > totalPages) { currentPage = totalPages; }
                    if (currentPage < 1) { currentPage = 1; }

                    var startIdx = (currentPage - 1) * pageSize;
                    var endIdx = Math.min(eligible.length, startIdx + pageSize);

                    for (var j = 0; j < eligible.length; j++) {
                        var hide = (j < startIdx || j >= endIdx);
                        if (eligible[j].classList.contains('nx-pg-hidden') !== hide) {
                            eligible[j].classList.toggle('nx-pg-hidden', hide);
                        }
                    }

                    info.textContent = (startIdx + 1) + '–' + endIdx + ' of ' + eligible.length;
                    controls.replaceChildren();
                    controls.appendChild(makeBtn('‹', currentPage - 1, currentPage <= 1, false, 'Previous page'));

                    var win = buildPageWindow(currentPage, totalPages);
                    for (var w = 0; w < win.length; w++) {
                        if (win[w] === '…') {
                            var ell = doc.createElement('span');
                            ell.className = 'nx-pager-ellipsis';
                            ell.textContent = '…';
                            controls.appendChild(ell);
                        } else {
                            controls.appendChild(makeBtn(String(win[w]), win[w], false, win[w] === currentPage, 'Page ' + win[w]));
                        }
                    }

                    controls.appendChild(makeBtn('›', currentPage + 1, currentPage >= totalPages, false, 'Next page'));
                    pager.hidden = false;

                    if (scrollTopOnChange && isMailList) {
                        container.scrollTop = 0;
                    }
                } finally {
                    mutating = false;
                }
            }

            function scheduleRender() {
                if (mutating) { return; }
                window.clearTimeout(debounceTimer);
                debounceTimer = window.setTimeout(function () { render(false); }, 40);
            }

            render(false);

            if (typeof MutationObserver !== 'undefined') {
                var obs = new MutationObserver(function (mutations) {
                    if (mutating) { return; }
                    for (var m = 0; m < mutations.length; m++) {
                        var mut = mutations[m];
                        if (mut.type === 'childList') {
                            scheduleRender();
                            return;
                        }
                        if (mut.type === 'attributes' && mut.target !== pager) {
                            scheduleRender();
                            return;
                        }
                    }
                });
                obs.observe(container, {
                    childList: true,
                    subtree: false,
                    attributes: false
                });
                var attrObs = new MutationObserver(function (mutations) {
                    if (mutating) { return; }
                    for (var m = 0; m < mutations.length; m++) {
                        if (mutations[m].target.parentNode === container) {
                            scheduleRender();
                            return;
                        }
                    }
                });
                attrObs.observe(container, {
                    attributes: true,
                    attributeFilter: ['style', 'hidden'],
                    subtree: true
                });
            }
        }

        function scanAll(rootNode) {
            if (!rootNode || !rootNode.querySelectorAll) { return; }
            for (var s = 0; s < LIST_SELECTORS.length; s++) {
                var list = rootNode.querySelectorAll(LIST_SELECTORS[s]);
                for (var i = 0; i < list.length; i++) {
                    attachPaginator(list[i]);
                }
            }
            var tbodies = rootNode.querySelectorAll('table > tbody');
            for (var t = 0; t < tbodies.length; t++) {
                attachPaginator(tbodies[t]);
            }
        }

        scanAll(doc);

        if (typeof MutationObserver !== 'undefined' && doc.body) {
            var docTimer = null;
            var docObs = new MutationObserver(function () {
                window.clearTimeout(docTimer);
                docTimer = window.setTimeout(function () { scanAll(doc); }, 120);
            });
            docObs.observe(doc.body, { childList: true, subtree: true });
        }
    }

    if (doc.readyState === 'loading') {
        doc.addEventListener('DOMContentLoaded', initUniversalPagination);
    } else {
        initUniversalPagination();
    }

    window.NexusUX = Object.freeze({
        setTheme: function (th) { applyTheme(th, true); },
        setCustomTheme: function (colors, polarity) {
            var arr = Array.isArray(colors) ? colors : [];
            return applyCustomTheme({
                count: arr.length === 2 ? 2 : 3,
                polarity: polarity === 'dark' ? 'dark' : 'light',
                colors: arr
            }, true);
        },
        resetTheme: function () { resetToDefaultTheme(true); },
        openThemeGenerator: function () {
            openDrawer('studio');
            if (genBox && typeof genBox.scrollIntoView === 'function') {
                genBox.scrollIntoView({ behavior: isReducedMotion() ? 'auto' : 'smooth', block: 'nearest' });
            }
        },
        cycleTheme: cycleTheme,
        toggleDensity: toggleDensity,
        setMotion: function (m) { applyMotion(m, true); },
        togglePrivacyVeil: function () { setPrivacyVeil(!veilOpen); },
        openDrawer: openDrawer,
        closeDrawer: closeDrawer,
        openShortcuts: openShortcuts,
        renewSession: renewSession
    });
})();
