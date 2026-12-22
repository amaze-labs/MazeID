// Hides a page toast (`[data-autohide]`) after 4 s. Without JavaScript it stays on the page.
(function () {
  var slots = document.querySelectorAll("[data-autohide]");
  if (!slots.length) return;
  setTimeout(function () {
    slots.forEach(function (el) {
      el.hidden = true;
    });
  }, 4000);
})();
