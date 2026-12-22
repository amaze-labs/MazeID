// Global search palette. Without JavaScript the topbar field is a GET form to /search and the rail
// and phone buttons are links to it; this script takes them over: Cmd/Ctrl+K, focusing the topbar
// field or pressing either button opens the palette. Results come from /search.json (debounced).
(function () {
  var root = document.getElementById("gs-palette");
  if (!root || !window.mazeModal) return;
  var input = document.getElementById("gs-q");
  var list = document.getElementById("gs-list");
  var msg = root.querySelector(".gs-msg");
  var closeBtn = root.querySelector(".gs-close");
  var modal = window.mazeModal;  // modal.js: the shell's inert and Esc/Tab for the top dialog
  var d = root.dataset;
  var DELAY = 150;
  var MIN = 2;
  var timer = null;
  var pending = null;
  var opener = null;
  var active = -1;
  var isOpen = false;

  var isMac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || "");
  document.querySelectorAll(".gs-se kbd").forEach(function (k) {
    k.textContent = isMac ? k.getAttribute("data-mac") : k.getAttribute("data-other");
  });

  function options() { return list.querySelectorAll('[role="option"]'); }

  function setActive(i) {
    var opts = options();
    active = opts.length ? (i + opts.length) % opts.length : -1;
    opts.forEach(function (o, n) { o.setAttribute("aria-selected", n === active ? "true" : "false"); });
    if (active >= 0) {
      input.setAttribute("aria-activedescendant", opts[active].id);
      opts[active].scrollIntoView({ block: "nearest" });
    } else {
      input.removeAttribute("aria-activedescendant");
    }
  }

  function clearList() {
    list.textContent = "";
    input.setAttribute("aria-expanded", "false");
    setActive(-1);
  }

  function say(text) { msg.textContent = text || ""; }

  function iconFor(kind) {
    var tpl = document.getElementById("gs-icon-" + kind);
    return tpl ? tpl.content.cloneNode(true) : document.createDocumentFragment();
  }

  function appendOption(n, h) {
    var li = document.createElement("li");
    li.className = "gs-opt";
    li.id = "gs-o-" + n;
    li.setAttribute("role", "option");
    li.setAttribute("aria-selected", "false");
    var a = document.createElement("a");
    a.href = h.href;
    a.tabIndex = -1;
    var ic = document.createElement("span");
    ic.className = "gs-ic";
    ic.appendChild(iconFor(h.kind));
    var tx = document.createElement("span");
    tx.className = "gs-tx";
    var strong = document.createElement("strong");
    strong.textContent = h.label;
    tx.appendChild(strong);
    if (h.sub) {
      var small = document.createElement("small");
      small.textContent = h.sub;
      tx.appendChild(small);
    }
    a.appendChild(ic);
    a.appendChild(tx);
    if (h.kind !== "search") {
      var kind = document.createElement("span");
      kind.className = "gs-kind";
      kind.textContent = d["kind" + h.kind.charAt(0).toUpperCase() + h.kind.slice(1)] || "";
      a.appendChild(kind);
    }
    li.appendChild(a);
    li.addEventListener("mousemove", function () { if (active !== n) setActive(n); });
    list.appendChild(li);
  }

  function render(hits) {
    clearList();
    if (!hits.length) { say(d.empty); return; }
    say("");
    hits.forEach(function (h, n) { appendOption(n, h); });
    appendOption(hits.length, { kind: "search", href: d.page + "?q=" + encodeURIComponent(input.value.trim()),
      label: d.all.replace("{q}", function () { return input.value.trim(); }), sub: "" });
    input.setAttribute("aria-expanded", "true");
    setActive(0);
    // The count is for screen readers only (the rows are the visible answer).
    msg.classList.add("sr-only");
    say((hits.length === 1 ? d.countOne : d.countOther).replace("{count}", function () { return String(hits.length); }));
  }

  function search() {
    var q = input.value.trim();
    if (pending) { pending.abort(); pending = null; }
    if (q.length < MIN) { clearList(); msg.classList.remove("sr-only"); say(d.start); return; }
    var ctl = window.AbortController ? new AbortController() : null;
    pending = ctl;
    fetch(d.endpoint + "?q=" + encodeURIComponent(q), {
      headers: { Accept: "application/json" },
      credentials: "same-origin",
      signal: ctl ? ctl.signal : undefined
    }).then(function (r) {
      if (!r.ok) throw new Error("status " + r.status);
      return r.json();
    }).then(function (hits) {
      if (pending !== ctl || !isOpen) return;
      pending = null;
      if (!Array.isArray(hits)) throw new Error("shape");
      render(hits);
    }).catch(function (e) {
      if (e && e.name === "AbortError") return;
      clearList();
      msg.classList.remove("sr-only");
      say(d.error);
    });
  }

  function open(from) {
    if (isOpen) { input.focus(); return; }
    // Another dialog (the attempt inspector) is open: the palette never stacks on top of it.
    if (modal.depth() > 0) return false;
    isOpen = true;
    opener = from || document.activeElement;
    root.hidden = false;
    modal.open(dialog);
    document.documentElement.style.overflow = "hidden";
    input.value = "";
    clearList();
    msg.classList.remove("sr-only");
    say(d.start);
    input.focus();
  }

  function close() {
    if (!isOpen) return;
    isOpen = false;
    clearTimeout(timer);
    if (pending) { pending.abort(); pending = null; }
    root.hidden = true;
    modal.close(dialog);
    document.documentElement.style.overflow = "";
    var back = opener;
    opener = null;
    if (back && back.focus && document.contains(back)) back.focus();
  }

  input.addEventListener("input", function () {
    clearTimeout(timer);
    timer = setTimeout(search, DELAY);
  });

  // Keys reach these handlers through modal.js, and only while the palette is the top dialog.
  var dialog = {
    onEscape: function () { close(); },
    onTab: function (e) {
      // Focus trap: the field and the close button are the only stops.
      var stops = [input, closeBtn];
      var i = stops.indexOf(document.activeElement);
      e.preventDefault();
      stops[(i + (e.shiftKey ? -1 : 1) + stops.length) % stops.length].focus();
    },
    onKey: function (e) {
      if (e.key === "ArrowDown") { e.preventDefault(); setActive(active + 1); return; }
      if (e.key === "ArrowUp") { e.preventDefault(); setActive(active < 0 ? -1 : active - 1); return; }
      if (e.key === "Enter" && document.activeElement === input) {
        e.preventDefault();
        var opts = options();
        var a = active >= 0 && opts[active] ? opts[active].querySelector("a") : null;
        if (a) { window.location.href = a.href; return; }
        var q = input.value.trim();
        if (q) window.location.href = d.page + "?q=" + encodeURIComponent(q);
      }
    }
  };

  root.addEventListener("mousedown", function (e) {
    if (e.target === root) { close(); return; }
    // Inside the dialog focus never leaves the field or the close button.
    if (e.target !== input && !closeBtn.contains(e.target)) { e.preventDefault(); input.focus(); }
  });
  closeBtn.addEventListener("click", close);

  // Cmd/Ctrl+K toggles the palette. While another dialog (the inspector) is open it does nothing
  // (the browser's own shortcut is still suppressed): close that dialog first.
  document.addEventListener("keydown", function (e) {
    if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (isOpen) close(); else open(document.activeElement);
    }
  });

  document.querySelectorAll("[data-gs-open]").forEach(function (el) {
    if (el.tagName === "A") {
      el.addEventListener("click", function (e) {
        if (e.metaKey || e.ctrlKey || e.shiftKey || e.button) return;
        e.preventDefault();
        open(el);
      });
      return;
    }
    // The topbar field: click, Enter or typing opens the palette; plain focus (Tab) does not.
    el.addEventListener("click", function () { open(el); });
    el.addEventListener("keydown", function (e) {
      if (e.key === "Enter" && !e.metaKey && !e.ctrlKey) { e.preventDefault(); open(el); }
    });
    el.addEventListener("input", function () {
      var typed = el.value;
      el.value = "";
      open(el);
      input.value = typed;
      clearTimeout(timer);
      timer = setTimeout(search, DELAY);
    });
  });
})();
