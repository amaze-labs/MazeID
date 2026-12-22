// Attempt inspector. Without JavaScript every feed row is a link to the full page and the tabs are
// ?tab= links. With it: tabs switch in place, "Copia come JSON" copies, and on the Autenticazioni
// page a feed row opens the attempt as a dialog (a right drawer from 768 px, a bottom sheet below)
// from ?fragment=1. The fragment is server-rendered and escaped; it is parsed with DOMParser
// (its scripts never run) and moved in with replaceChildren, never written as markup here.
(function () {
  function selectTab(root, id) {
    root.querySelectorAll("[data-tab]").forEach(function (tab) {
      var on = tab.getAttribute("data-tab") === id;
      tab.setAttribute("aria-selected", on ? "true" : "false");
      tab.setAttribute("data-active", on ? "true" : "false");
      tab.tabIndex = on ? 0 : -1;
    });
    root.querySelectorAll(".in-panel").forEach(function (panel) {
      panel.hidden = panel.id !== "in-panel-" + id;
    });
  }

  function plainClick(ev) {
    return ev.button === 0 && !ev.metaKey && !ev.ctrlKey && !ev.shiftKey && !ev.altKey;
  }

  function setup(root) {
    var tabs = Array.prototype.slice.call(root.querySelectorAll("[data-tab]"));
    tabs.forEach(function (tab, i) {
      tab.tabIndex = tab.getAttribute("aria-selected") === "true" ? 0 : -1;
      tab.addEventListener("click", function (ev) {
        if (!plainClick(ev)) return;
        ev.preventDefault();
        selectTab(root, tab.getAttribute("data-tab"));
      });
      tab.addEventListener("keydown", function (ev) {
        var step = ev.key === "ArrowRight" ? 1 : ev.key === "ArrowLeft" ? -1 : 0;
        if (!step) return;
        ev.preventDefault();
        var next = tabs[(i + step + tabs.length) % tabs.length];
        selectTab(root, next.getAttribute("data-tab"));
        next.focus();
      });
    });
    var copy = root.querySelector("[data-copy-json]");
    var source = root.querySelector(".in-json");
    if (copy && source && navigator.clipboard && navigator.clipboard.writeText) {
      copy.hidden = false;
      var label = copy.querySelector("span:last-child");
      var text = label ? label.textContent : "";
      copy.addEventListener("click", function () {
        navigator.clipboard.writeText(source.value).then(function () {
          if (!label) return;
          label.textContent = copy.getAttribute("data-done") || text;
          window.setTimeout(function () { label.textContent = text; }, 2200);
        }, function () {});
      });
    }
  }

  var page = document.querySelector(".in-page .in-root");
  if (page) setup(page);

  var feed = document.querySelector("[data-live-feed]");
  var scrim = document.querySelector("[data-inspector]");
  if (!feed || !scrim || !window.fetch || !window.DOMParser || !window.mazeModal) return;
  var modal = window.mazeModal;  // modal.js: the shell's inert and Esc/Tab for the top dialog
  var dialog = scrim.querySelector(".in-drawer");
  // Outside the shell, which goes inert while the dialog is open.
  document.body.appendChild(scrim);
  var opener = null;
  var openerId = null;
  var busy = false;

  function focusables() {
    return Array.prototype.filter.call(
      dialog.querySelectorAll("a[href], button, input, textarea, select, [tabindex]"),
      function (el) {
        return !el.disabled && el.tabIndex >= 0 && !el.hidden && el.getClientRects().length > 0;
      }
    );
  }

  function close() {
    if (scrim.hidden) return;
    scrim.hidden = true;
    dialog.replaceChildren();
    modal.close(drawer);
    feed.querySelectorAll('.au-ar[data-open="true"]').forEach(function (r) { r.removeAttribute("data-open"); });
    var back = opener && document.body.contains(opener) ? opener : null;
    if (!back && openerId) back = feed.querySelector('.au-ar[data-id="' + openerId + '"]');
    if (!back) {
      back = feed;
      if (!back.hasAttribute("tabindex")) back.setAttribute("tabindex", "-1");
    }
    back.focus();
    opener = null;
  }

  function show(root, row) {
    // Another dialog opened while the fragment loaded (the palette): never stack under or on it.
    if (modal.depth() > 0 && scrim.hidden) return;
    dialog.replaceChildren(document.importNode(root, true));
    var inserted = dialog.firstElementChild;
    var title = inserted.querySelector("#in-title");
    if (title) dialog.setAttribute("aria-labelledby", "in-title");
    opener = row;
    openerId = row.getAttribute("data-id");
    feed.querySelectorAll('.au-ar[data-open="true"]').forEach(function (r) { r.removeAttribute("data-open"); });
    row.setAttribute("data-open", "true");  // the frame marks the open attempt in the list
    scrim.hidden = false;
    modal.open(drawer);
    setup(inserted);
    inserted.querySelectorAll("[data-close]").forEach(function (link) {
      link.addEventListener("click", function (ev) {
        if (!plainClick(ev)) return;
        ev.preventDefault();
        close();
      });
    });
    dialog.focus();
  }

  function open(row) {
    if (busy) return;
    busy = true;
    var href = row.getAttribute("href");
    fetch(href + (href.indexOf("?") < 0 ? "?" : "&") + "fragment=1", {
      credentials: "same-origin",
      headers: { Accept: "text/html" },
    })
      .then(function (r) {
        // A redirect means the session ended: let the full page take over (login, then back).
        if (!r.ok || r.redirected) throw new Error("status " + r.status);
        return r.text();
      })
      .then(function (text) {
        var doc = new DOMParser().parseFromString(text, "text/html");
        var root = doc.querySelector(".in-root");
        if (!root) throw new Error("no inspector");
        show(root, row);
      })
      .catch(function () {
        window.location.href = href;
      })
      .then(function () {
        busy = false;
      });
  }

  // Delegated: rows prepended later by live.js open the same way.
  feed.addEventListener("click", function (ev) {
    var row = ev.target.closest ? ev.target.closest("a.au-ar") : null;
    if (!row || ev.defaultPrevented || !plainClick(ev)) return;
    ev.preventDefault();
    open(row);
  });

  scrim.addEventListener("click", function (ev) {
    if (ev.target === scrim) close();
  });

  // Keys reach these handlers through modal.js, and only while the drawer is the top dialog.
  var drawer = {
    onEscape: function () { close(); },
    onTab: trapTab
  };

  function trapTab(ev) {
    var items = focusables();
    if (!items.length) {
      ev.preventDefault();
      dialog.focus();
      return;
    }
    var first = items[0];
    var last = items[items.length - 1];
    var inside = dialog.contains(document.activeElement);
    if (ev.shiftKey && (document.activeElement === first || !inside || document.activeElement === dialog)) {
      ev.preventDefault();
      last.focus();
    } else if (!ev.shiftKey && (document.activeElement === last || !inside)) {
      ev.preventDefault();
      first.focus();
    }
  }
})();
