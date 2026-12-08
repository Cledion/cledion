// The review page's one script, served from the binary. Every page works without it.
"use strict";

document.addEventListener("DOMContentLoaded", function () {
  // Typing an own answer chooses "neither".
  var own = document.querySelector("textarea[name=own]");
  var neither = document.querySelector("input[name=choice][value=neither]");
  if (own && neither) {
    own.addEventListener("input", function () {
      neither.checked = true;
    });
  }

  // A confirm or an export asks once more before it writes a file.
  document.querySelectorAll("button[data-ask]").forEach(function (button) {
    button.addEventListener("click", function (event) {
      if (!window.confirm(button.getAttribute("data-ask"))) {
        event.preventDefault();
      }
    });
  });
});
