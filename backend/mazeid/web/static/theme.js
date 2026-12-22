/* Theme choice: "system" | "light" | "dark". The server reads the cookie and renders
   data-theme on <html>; this only writes the cookie and updates the page without a reload. */
(function () {
  var NAME = "mazeid_theme";
  window.setTheme = function (choice) {
    var root = document.documentElement;
    if (choice === "light" || choice === "dark") {
      document.cookie = NAME + "=" + choice + "; Max-Age=31536000; Path=/; SameSite=Lax";
      root.setAttribute("data-theme", choice);
    } else {
      document.cookie = NAME + "=; Max-Age=0; Path=/; SameSite=Lax";
      root.removeAttribute("data-theme");
    }
    var current = choice === "light" || choice === "dark" ? choice : "system";
    document.querySelectorAll(".theme-switch").forEach(function (el) {
      el.setAttribute("data-value", current);
      el.querySelectorAll("[data-theme-choice]").forEach(function (b) {
        b.setAttribute("aria-pressed", b.getAttribute("data-theme-choice") === current ? "true" : "false");
      });
    });
  };

  // The switch ships `hidden` (it does nothing without JS); show it and wire its buttons.
  document.querySelectorAll(".theme-switch").forEach(function (el) {
    el.querySelectorAll("[data-theme-choice]").forEach(function (b) {
      b.addEventListener("click", function () { window.setTheme(b.getAttribute("data-theme-choice")); });
    });
    el.hidden = false;
  });
})();
