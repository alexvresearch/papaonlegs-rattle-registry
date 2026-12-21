// Theme toggle and copy buttons. Everything on this site is readable without
// any of it; see the .no-js rules in styles.css.
//
// The initial theme is applied by a tiny inline script in <head> rather than
// here, because anything deferred runs after first paint and the reader would
// see a flash of the wrong background.

(function () {
  "use strict";

  var root = document.documentElement;

  function stored() {
    try {
      return localStorage.getItem("theme");
    } catch (e) {
      // Private windows and blocked site data both throw on access rather than
      // returning null, so this has to be caught, not checked.
      return null;
    }
  }

  function systemIsDark() {
    return (
      window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
    );
  }

  function current() {
    return root.getAttribute("data-theme") || (systemIsDark() ? "dark" : "light");
  }

  function label(button) {
    // The button names the theme it switches *to*, which is what readers expect
    // of a toggle, and says so to a screen reader as well.
    var next = current() === "dark" ? "light" : "dark";
    button.textContent = next === "dark" ? "Dark" : "Light";
    button.setAttribute("aria-label", "Switch to the " + next + " theme");
  }

  function wireToggle() {
    var button = document.querySelector(".theme-toggle");
    if (!button) return;
    label(button);
    button.addEventListener("click", function () {
      var next = current() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try {
        localStorage.setItem("theme", next);
      } catch (e) {
        // Remembering is a convenience; the toggle still works for this page.
      }
      label(button);
    });

    // Follow the system while the reader has not chosen, and stop following the
    // moment they do.
    if (window.matchMedia) {
      var query = window.matchMedia("(prefers-color-scheme: dark)");
      var onChange = function () {
        if (!stored()) label(button);
      };
      if (query.addEventListener) query.addEventListener("change", onChange);
      else if (query.addListener) query.addListener(onChange);
    }
  }

  function wireCopy() {
    var blocks = document.querySelectorAll("pre");
    Array.prototype.forEach.call(blocks, function (pre) {
      var code = pre.querySelector("code");
      if (!code) return;
      var button = document.createElement("button");
      button.className = "copy";
      button.type = "button";
      button.textContent = "Copy";
      button.setAttribute("aria-label", "Copy this snippet");
      button.addEventListener("click", function () {
        var text = code.innerText;
        var done = function (ok) {
          button.textContent = ok ? "Copied" : "Select it";
          setTimeout(function () {
            button.textContent = "Copy";
          }, 1400);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(
            function () { done(true); },
            function () { done(false); }
          );
        } else {
          // No clipboard API, so select the text and let the reader copy it
          // rather than pretending the button did something.
          var range = document.createRange();
          range.selectNodeContents(code);
          var selection = window.getSelection();
          selection.removeAllRanges();
          selection.addRange(range);
          done(false);
        }
      });
      pre.appendChild(button);
    });
  }

  wireToggle();
  wireCopy();
})();
