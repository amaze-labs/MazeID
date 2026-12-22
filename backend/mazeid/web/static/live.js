// Live feed of the Autenticazioni page. Without JavaScript the page is complete and the "Aggiorna"
// link reloads it; this script polls events.json while the tab is visible and prepends new rows.
// Every value from the server goes in through textContent: no markup is ever built from data.
(function () {
  var feed = document.querySelector("[data-live-feed]");
  if (!feed || !window.fetch) return;
  var d = feed.dataset;
  var BASE = Math.max(1000, parseInt(d.interval, 10) || 5000);
  var MAX_DELAY = 60000;
  var MAX_ROWS = parseInt(d.max, 10) || 50;
  var FRESH_MS = 3000;
  var after = parseInt(d.after, 10) || 0;
  var delay = BASE;
  var timer = null;
  var busy = false;
  var badge = document.querySelector("[data-live-badge]");
  var empty = document.querySelector(".au-feed-empty");
  var refresh = document.querySelector(".au-refresh");
  // JavaScript is on: the live badge shows and the manual refresh link is not needed.
  if (badge) badge.hidden = false;
  if (refresh) refresh.hidden = true;
  feed.querySelectorAll(".au-ar").forEach(function (row) {
    var id = parseInt(row.getAttribute("data-id"), 10);
    if (id > after) after = id;
  });

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function two(top, sub) {
    var wrap = el("span", top[0]);
    wrap.appendChild(el(top[1], null, top[2]));
    wrap.appendChild(el("small", null, sub));
    return wrap;
  }

  function badgeFor(ev) {
    var b = el("span", "badge");
    b.setAttribute("data-tone", ev.accepted ? "ok" : "bad");
    b.appendChild(document.createElement("i"));
    b.appendChild(el("span", null, ev.result));
    return b;
  }

  function build(ev) {
    var a = el("a", "au-ar");
    a.setAttribute("href", ev.href);
    a.setAttribute("data-id", String(ev.id));
    a.setAttribute("data-fresh", "true");
    a.setAttribute("data-accepted", ev.accepted ? "true" : "false");
    var g = el("span", "au-g");
    var glyph = document.getElementById("au-glyph-" + ev.icon);
    if (glyph) g.appendChild(glyph.content.cloneNode(true));
    a.appendChild(g);
    a.appendChild(el("span", "au-t", ev.time));
    a.appendChild(two(["au-who", "strong", ev.device], ev.owner));
    a.appendChild(two(["au-ap", "span", ev.ap], ev.site));
    var res = el("span", "au-res");
    res.appendChild(badgeFor(ev));
    a.appendChild(res);
    a.appendChild(el("span", "au-rs", ev.reason));
    a.appendChild(el("span", "au-ms", ev.ms));
    window.setTimeout(function () { a.removeAttribute("data-fresh"); }, FRESH_MS);
    return a;
  }

  function show(events) {
    if (!events.length) return;
    // Newest first: insert from the oldest so the newest ends up on top.
    for (var i = events.length - 1; i >= 0; i--) {
      var ev = events[i];
      if (ev.id > after) after = ev.id;
      feed.insertBefore(build(ev), feed.firstChild);
    }
    while (feed.children.length > MAX_ROWS) feed.removeChild(feed.lastChild);
    if (empty) empty.hidden = true;
  }

  function url() {
    var q = "?after=" + encodeURIComponent(after);
    if (d.only) q += "&only=" + encodeURIComponent(d.only);
    if (d.q) q += "&q=" + encodeURIComponent(d.q);
    if (d.site) q += "&site=" + encodeURIComponent(d.site);
    return d.endpoint + q;
  }

  function schedule() {
    window.clearTimeout(timer);
    timer = window.setTimeout(tick, delay);
  }

  function tick() {
    if (document.visibilityState !== "visible") return; // resumed by visibilitychange
    if (busy) return schedule();
    busy = true;
    fetch(url(), { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then(function (r) {
        if (!r.ok) throw new Error("status " + r.status);
        return r.json();
      })
      .then(function (events) {
        if (Array.isArray(events)) show(events);
        delay = BASE;
      })
      .catch(function () {
        delay = Math.min(delay * 2, MAX_DELAY);
      })
      .then(function () {
        busy = false;
        schedule();
      });
  }

  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "visible") {
      delay = BASE;
      window.clearTimeout(timer);
      tick();
    } else {
      window.clearTimeout(timer);
    }
  });
  schedule();
})();
