// Progressive enhancement for the pages that hand something over: the system share sheet button
// (where navigator.share exists) and the copy buttons (password, link, commands). Without this
// file the page still works: the values are selectable and the plain share links stay.
(function () {
  document.documentElement.classList.add("js");

  var share = document.querySelector("[data-share]");
  if (share && typeof navigator.share === "function") {
    share.hidden = false;
    share.addEventListener("click", function () {
      navigator
        .share({ title: share.dataset.title, text: share.dataset.text })
        .catch(function () {});
    });
  }

  var toast = document.querySelector("[data-copy-toast]");
  var toastTimer;

  function sourceOf(button) {
    var box = button.closest(".cf, .cb");
    var node = box && box.querySelector("code, input, pre");
    if (!node) return "";
    return node.value !== undefined && node.tagName === "INPUT" ? node.value : node.textContent;
  }

  function fallbackCopy(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (e) {}
    document.body.removeChild(area);
    return ok;
  }

  function done(button) {
    button.setAttribute("data-copied", "");
    if (toast) {
      toast.hidden = false;
      clearTimeout(toastTimer);
      toastTimer = setTimeout(function () {
        toast.hidden = true;
      }, 2200);
    }
    setTimeout(function () {
      button.removeAttribute("data-copied");
    }, 2200);
  }

  document.querySelectorAll("[data-copy]").forEach(function (button) {
    button.addEventListener("click", function () {
      var text = sourceOf(button);
      if (!text) return;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(
          function () {
            done(button);
          },
          function () {
            if (fallbackCopy(text)) done(button);
          }
        );
      } else if (fallbackCopy(text)) {
        done(button);
      }
    });
  });
})();
