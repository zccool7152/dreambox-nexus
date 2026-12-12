/* Dreambox Nexus PM — Reporting Studio Client */
(function () {
    'use strict';

    var printBtn = document.getElementById('pmReportPrintBtn');
    if (printBtn) {
        printBtn.addEventListener('click', function () {
            window.print();
        });
    }
})();
