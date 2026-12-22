// Shared modal stack for the dialogs scripts open (the ⌘K palette, the attempt inspector). Loaded
// before search.js and inspector.js. It is the only code that sets `.shell.inert` (inert while any
// dialog is open, cleared when the last one closes) and the only Esc/Tab listener for dialogs: the
// key goes to the top dialog alone, so two open dialogs never both close on one Esc nor fight over
// Tab. Dialogs rendered by the server (dialog_open) set `inert` on the shell's parts themselves and
// are not touched here. Without JavaScript none of this runs: every dialog is a page.
(function () {
  var stack = [];
  var shell = document.querySelector(".shell");

  function sync() {
    if (shell) shell.inert = stack.length > 0;
  }

  function indexOf(m) {
    return stack.indexOf(m);
  }

  // m: { onEscape: fn(ev), onTab: fn(ev), onKey: fn(ev) (optional, other keys) }.
  function open(m) {
    if (indexOf(m) < 0) stack.push(m);
    sync();
  }

  function close(m) {
    var i = indexOf(m);
    if (i >= 0) stack.splice(i, 1);
    sync();
  }

  function top() {
    return stack.length ? stack[stack.length - 1] : null;
  }

  // On the document, not a dialog: a click on a non-focusable part must not lose Esc and Tab.
  document.addEventListener("keydown", function (ev) {
    var m = top();
    if (!m) return;
    if (ev.key === "Escape") {
      ev.preventDefault();
      m.onEscape(ev);
      return;
    }
    if (ev.key === "Tab") {
      m.onTab(ev);
      return;
    }
    if (m.onKey) m.onKey(ev);
  });

  window.mazeModal = {
    open: open,
    close: close,
    isTop: function (m) { return top() === m; },
    depth: function () { return stack.length; }
  };
})();
