// Small progressive-enhancement script, loaded from 'self'.
// Moving this out of inline onchange= handlers lets the Content-Security-Policy
// use a strict script-src 'self' (no 'unsafe-inline') - see ZAP CSP fix.
document.querySelectorAll("select[data-autosubmit]").forEach(function (sel) {
  sel.addEventListener("change", function () {
    this.form.submit();
  });
});