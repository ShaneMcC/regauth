// Progressive enhancement only; every page works without this.
document.addEventListener("click", function (e) {
  var confirmEl = e.target.closest("[data-confirm]");
  if (confirmEl && !window.confirm(confirmEl.getAttribute("data-confirm"))) {
    e.preventDefault();
    return;
  }
  var copyEl = e.target.closest("[data-copy]");
  if (copyEl) {
    var src = document.querySelector(copyEl.getAttribute("data-copy"));
    if (!src || !navigator.clipboard) return;
    navigator.clipboard.writeText(src.textContent.trim()).then(function () {
      var old = copyEl.textContent;
      copyEl.textContent = "Copied";
      setTimeout(function () { copyEl.textContent = old; }, 1200);
    });
  }
});
