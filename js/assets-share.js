/*!
 * Dreambox Nexus — Public One-Time Share Link Redeemer (CSP-Safe, Zero Dependencies)
 */
(function () {
    'use strict';

    var root = document.getElementById('assetShareRoot');
    if (!root) { return; }

    var appBase = root.getAttribute('data-app-base') || '';
    var token = root.getAttribute('data-token') || '';
    var csrfToken = root.getAttribute('data-csrf') || '';
    var fallbackFilename = root.getAttribute('data-filename') || 'download.bin';
    var isOneTime = root.getAttribute('data-one-time') === '1';

    var form = document.getElementById('shareRedeemForm');
    var btn = document.getElementById('shareDownloadBtn');
    var passInput = document.getElementById('sharePassphrase');
    var banner = document.getElementById('shareBanner');
    var burnedNotice = document.getElementById('shareBurnedNotice');
    var burnWarning = document.getElementById('shareBurnWarning');
    var remainingVal = document.getElementById('shareRemainingVal');

    function showBanner(msg, type) {
        if (!banner) { return; }
        banner.textContent = msg;
        banner.className = 'nx-ast-banner' + (type ? ' is-' + type : '');
        banner.hidden = false;
    }

    function parseFilename(contentDisposition) {
        if (!contentDisposition) { return fallbackFilename; }
        var match = contentDisposition.match(/filename="([^"]+)"/i);
        return (match && match[1]) ? match[1] : fallbackFilename;
    }

    if (form) {
        form.addEventListener('submit', function (e) {
            e.preventDefault();
            if (!btn) { return; }
            btn.disabled = true;
            btn.textContent = 'Decrypting & Streaming…';
            if (banner) { banner.hidden = true; }

            var payload = {};
            if (passInput) {
                payload.passphrase = passInput.value;
            }

            var reqHeaders = { 'Content-Type': 'application/json', 'Accept': 'application/json' };
            if (csrfToken) {
                reqHeaders['X-CSRF-Token'] = csrfToken;
            }

            fetch(appBase + '/api/v1/assets/share/' + encodeURIComponent(token) + '/redeem', {
                method: 'POST',
                headers: reqHeaders,
                credentials: 'same-origin',
                body: JSON.stringify(payload)
            }).then(function (resp) {
                if (!resp.ok) {
                    return resp.json().catch(function () { return { message: 'Unable to redeem share link (HTTP ' + resp.status + ').' }; }).then(function (errJson) {
                        throw new Error(errJson.message || 'Share link denied.');
                    });
                }
                var filename = parseFilename(resp.headers.get('Content-Disposition'));
                return resp.blob().then(function (blob) {
                    return { blob: blob, filename: filename };
                });
            }).then(function (res) {
                var url = URL.createObjectURL(res.blob);
                var a = document.createElement('a');
                a.href = url;
                a.download = res.filename;
                document.body.appendChild(a);
                a.click();
                setTimeout(function () {
                    URL.revokeObjectURL(url);
                    if (a.parentNode) { a.parentNode.removeChild(a); }
                }, 1500);

                if (isOneTime) {
                    form.hidden = true;
                    if (burnWarning) { burnWarning.hidden = true; }
                    if (burnedNotice) { burnedNotice.hidden = false; }
                    if (remainingVal) { remainingVal.textContent = '0 (Burned)'; }
                } else {
                    btn.disabled = false;
                    btn.textContent = 'Download Secure File';
                    showBanner('File downloaded successfully.', 'ok');
                    if (remainingVal && /^\d+$/.test(remainingVal.textContent.trim())) {
                        var left = Math.max(0, parseInt(remainingVal.textContent.trim(), 10) - 1);
                        remainingVal.textContent = String(left);
                        if (left === 0) {
                            form.hidden = true;
                            if (burnedNotice) {
                                burnedNotice.textContent = 'Download complete — maximum download limit reached and link burned.';
                                burnedNotice.hidden = false;
                            }
                        }
                    }
                }
            }).catch(function (err) {
                btn.disabled = false;
                btn.textContent = isOneTime ? 'Download & Burn Link' : 'Download Secure File';
                showBanner(err && err.message ? err.message : 'Download failed.', 'err');
            });
        });
    }
})();
