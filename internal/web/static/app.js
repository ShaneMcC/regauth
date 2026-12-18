// Progressive enhancement only; every page works without this.
(function () {
  "use strict";

  function flash(el, text) {
    var old = el.textContent;
    el.textContent = text;
    el.classList.add("copied");
    setTimeout(function () { el.textContent = old; el.classList.remove("copied"); }, 1200);
  }

  function copy(text, el, label) {
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(text).then(function () { flash(el, label); });
  }

  document.addEventListener("click", function (e) {
    var confirmEl = e.target.closest("[data-confirm]");
    if (confirmEl && !window.confirm(confirmEl.getAttribute("data-confirm"))) {
      e.preventDefault();
      return;
    }
    var copyEl = e.target.closest("[data-copy]");
    if (copyEl) {
      var src = document.querySelector(copyEl.getAttribute("data-copy"));
      if (src) copy(src.textContent.trim(), copyEl, "Copied");
      return;
    }
    var textEl = e.target.closest("[data-copytext]");
    if (textEl && !window.getSelection().toString()) {
      copy(textEl.getAttribute("data-copytext"), textEl, "copied");
      return;
    }
    // <details> menus stay open until toggled; close them on outside clicks.
    document.querySelectorAll("details.menu[open]").forEach(function (d) {
      if (!d.contains(e.target)) d.removeAttribute("open");
    });
  });
})();
