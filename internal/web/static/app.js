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
    var trigger = e.target.closest("[data-palette]");
    if (trigger) {
      e.preventDefault();
      palette.open();
      return;
    }
    // Rows with data-href open on click, unless the click was on a control
    // or finished a text selection.
    var row = e.target.closest("tr[data-href]");
    if (row && !e.target.closest("a, button, input, label, select, textarea") && !window.getSelection().toString()) {
      if (e.ctrlKey || e.metaKey) window.open(row.getAttribute("data-href"), "_blank");
      else window.location.href = row.getAttribute("data-href");
      return;
    }
    // <details> menus stay open until toggled; close them on outside clicks.
    document.querySelectorAll("details.menu[open]").forEach(function (d) {
      if (!d.contains(e.target)) d.removeAttribute("open");
    });
  });

  // Delivery tables refresh in place while anything in them is pending or
  // sending; a pending delivery's own page reloads until it settles.
  (function () {
    var busy = "#deliveries .row-pending, #deliveries .row-sending";
    if (document.querySelector("[data-reload-pending]")) {
      setInterval(function () { if (!document.hidden) location.reload(); }, 5000);
    }
    if (!document.querySelector(busy)) return;
    var timer = setInterval(function () {
      if (document.hidden) return;
      fetch(location.href, { credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.text() : Promise.reject(r.status); })
        .then(function (html) {
          var fresh = new DOMParser().parseFromString(html, "text/html").getElementById("deliveries");
          var cur = document.getElementById("deliveries");
          if (fresh && cur) cur.replaceWith(fresh);
          if (!document.querySelector(busy)) clearInterval(timer);
        })
        .catch(function () { clearInterval(timer); });
    }, 5000);
  })();

  // Keep "5m ago" style times current on pages left open. Mirrors ago()
  // in render.go.
  function rel(t) {
    var d = (Date.now() - t) / 1000, future = d < 0, s;
    d = Math.abs(d);
    if (d < 60) s = Math.floor(d) + "s";
    else if (d < 3600) s = Math.floor(d / 60) + "m";
    else if (d < 48 * 3600) s = Math.floor(d / 3600) + "h";
    else if (d < 60 * 86400) s = Math.floor(d / 86400) + "d";
    else if (d < 730 * 86400) s = Math.floor(d / 86400 / 30) + "mo";
    else s = Math.floor(d / 86400 / 365) + "y";
    return future ? "in " + s : s + " ago";
  }
  setInterval(function () {
    if (document.hidden) return;
    document.querySelectorAll("time[data-rel]").forEach(function (el) {
      var t = Date.parse(el.getAttribute("datetime"));
      if (!isNaN(t)) el.textContent = rel(t);
    });
  }, 15000);

  var isMac = /Mac|iPhone|iPad/.test(navigator.platform);
  if (isMac) {
    document.querySelectorAll("[data-modkey]").forEach(function (k) { k.textContent = "⌘K"; });
  }

  // Command palette: Ctrl/Cmd+K or "/" to open, type to filter, arrows and
  // Enter to go. The index comes from /search.json, which applies the same
  // visibility rules as browsing.
  var palette = (function () {
    var dlg, input, list, index, items = [], sel = 0;
    var groups = { page: "Pages", namespace: "Namespaces", repo: "Repositories" };
    var icons = {
      page: '<path d="M5 12h14M12 5l7 7-7 7"/>',
      namespace: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/>',
      repo: '<path d="M21 8 12 3 3 8v8l9 5 9-5Z"/><path d="m3 8 9 5 9-5M12 13v8"/>'
    };

    function svg(kind) {
      return '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + icons[kind] + "</svg>";
    }

    function esc(s) {
      return s.replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; });
    }

    // Subsequence match; consecutive runs and word starts score higher.
    // Returns null when q isn't a subsequence of s.
    function match(q, s) {
      var ls = s.toLowerCase(), pos = [], score = 0, last = -2, j = 0;
      for (var i = 0; i < q.length; i++) {
        j = ls.indexOf(q[i], j);
        if (j < 0) return null;
        score += j === last + 1 ? 3 : 1;
        if (j === 0 || "/-_. ".indexOf(ls[j - 1]) >= 0) score += 2;
        pos.push(j);
        last = j++;
      }
      if (ls.indexOf(q) >= 0) score += q.length * 2;
      return { score: score - ls.length * 0.01, pos: pos };
    }

    function highlight(s, pos) {
      if (!pos) return esc(s);
      var out = "", set = {};
      pos.forEach(function (p) { set[p] = true; });
      for (var i = 0; i < s.length; i++) out += set[i] ? "<mark>" + esc(s[i]) + "</mark>" : esc(s[i]);
      return out;
    }

    function build() {
      dlg = document.createElement("dialog");
      dlg.className = "palette";
      dlg.setAttribute("aria-label", "Search");
      dlg.innerHTML =
        '<div class="palette-input"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>' +
        '<input type="text" placeholder="Search repositories, namespaces and pages…" autocomplete="off" spellcheck="false" role="combobox" aria-controls="palette-list" aria-expanded="true"></div>' +
        '<ul class="palette-list" id="palette-list" role="listbox"></ul>' +
        '<div class="palette-foot"><span><kbd>↑</kbd><kbd>↓</kbd> navigate</span><span><kbd>↵</kbd> open</span><span><kbd>esc</kbd> close</span></div>';
      document.body.appendChild(dlg);
      input = dlg.querySelector("input");
      list = dlg.querySelector("ul");
      input.addEventListener("input", function () { sel = 0; render(); });
      input.addEventListener("keydown", onKey);
      list.addEventListener("mousemove", function (e) {
        var li = e.target.closest(".palette-item");
        if (li && +li.dataset.i !== sel) { sel = +li.dataset.i; mark(); }
      });
      dlg.addEventListener("click", function (e) { if (e.target === dlg) dlg.close(); });
    }

    function load() {
      if (index) return Promise.resolve();
      return fetch("/search.json", { credentials: "same-origin" })
        .then(function (r) { return r.json(); })
        .then(function (d) { index = d; })
        .catch(function () { index = []; });
    }

    function render() {
      var q = input.value.trim().toLowerCase();
      if (!index) { list.innerHTML = '<li class="palette-empty">Loading…</li>'; return; }
      if (q) {
        items = index.map(function (it) {
          var m = match(q, it.label);
          return m && { it: it, m: m };
        }).filter(Boolean).sort(function (a, b) { return b.m.score - a.m.score; }).slice(0, 50);
      } else {
        // No query: pages, then a handful of the most recently updated repos.
        var repos = 0;
        items = index.filter(function (it) {
          return it.kind === "page" || (it.kind === "repo" && repos++ < 8);
        }).map(function (it) { return { it: it }; });
      }
      // Group by kind, groups ordered by their best match (items arrive in
      // score order and the sort is stable).
      var order = [];
      items.forEach(function (x) { if (order.indexOf(x.it.kind) < 0) order.push(x.it.kind); });
      items.sort(function (a, b) { return order.indexOf(a.it.kind) - order.indexOf(b.it.kind); });
      if (!items.length) {
        list.innerHTML = '<li class="palette-empty">Nothing matches “' + esc(input.value) + "”</li>";
        return;
      }
      var html = "", kind = null;
      items.forEach(function (x, i) {
        if (x.it.kind !== kind) {
          kind = x.it.kind;
          html += '<li class="palette-group" role="presentation">' + (!q && kind === "repo" ? "Recently updated" : groups[kind]) + "</li>";
        }
        html += '<li><a class="palette-item" role="option" data-i="' + i + '" href="' + esc(x.it.url) + '">' +
          '<span class="ico">' + svg(x.it.kind) + "</span>" +
          '<span class="label' + (x.it.kind === "repo" ? " mono" : "") + '">' + highlight(x.it.label, x.m && x.m.pos) + "</span>" +
          (x.it.hint ? '<span class="hint2">' + esc(x.it.hint) + "</span>" : "") + "</a></li>";
      });
      list.innerHTML = html;
      mark();
    }

    function mark() {
      list.querySelectorAll(".palette-item").forEach(function (a) {
        var on = +a.dataset.i === sel;
        a.setAttribute("aria-selected", on ? "true" : "false");
        if (on) a.scrollIntoView({ block: "nearest" });
      });
    }

    function onKey(e) {
      if (e.key === "ArrowDown" || (e.ctrlKey && e.key === "n")) {
        sel = Math.min(sel + 1, items.length - 1); mark(); e.preventDefault();
      } else if (e.key === "ArrowUp" || (e.ctrlKey && e.key === "p")) {
        sel = Math.max(sel - 1, 0); mark(); e.preventDefault();
      } else if (e.key === "Enter") {
        var a = list.querySelector('.palette-item[data-i="' + sel + '"]');
        if (!a) return;
        e.preventDefault();
        if (e.ctrlKey || e.metaKey) window.open(a.href, "_blank");
        else window.location.href = a.href;
      }
    }

    return {
      open: function () {
        if (!dlg) build();
        if (dlg.open) { input.select(); return; }
        input.value = "";
        sel = 0;
        dlg.showModal();
        render();
        load().then(render);
      }
    };
  })();

  document.addEventListener("keydown", function (e) {
    if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k") {
      e.preventDefault();
      palette.open();
      return;
    }
    var t = e.target;
    var typing = t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName);
    if (e.key === "/" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      palette.open();
    }
  });
})();
