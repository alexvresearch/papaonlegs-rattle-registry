// Theme toggle, copy buttons, and the module filter on the front page. Everything on this site is readable without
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

  // ---- filtering the module list ------------------------------------------
  //
  // Four filters, combined with AND: a text search, one proof mark, one
  // capability and one tag. Everything is read from the list itself (data-name,
  // data-tags, data-proof, data-caps and the visible description, all emitted
  // by the generator), so there is no second copy of the registry to drift. The
  // state lives in the URL — ?q=…&proof=total&cap=pure&tag=crypto — so any
  // filtered view can be linked.

  var TAGS_SHOWN = 12; // past this, the rest sit behind a "more" button

  // "#![total]" <-> "total" in the URL; "none" for a module with no mark.
  function proofSlug(mark) {
    if (!mark) return "none";
    var m = /^#!\[(.+)\]$/.exec(mark);
    return m ? m[1] : mark;
  }

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  function wireFilters() {
    var panel = document.getElementById("filters");
    var list = document.getElementById("module-list");
    if (!panel || !list) return;

    var input = document.getElementById("filter-q");
    var proofBox = document.getElementById("filter-proof");
    var tagBox = document.getElementById("filter-tags");
    var capBox = document.getElementById("filter-caps");
    var count = document.getElementById("filter-count");
    var clearTop = document.getElementById("filter-clear");
    var empty = document.getElementById("filter-empty");

    var items = Array.prototype.map.call(list.querySelectorAll("li.module"), function (li) {
      var tags = (li.getAttribute("data-tags") || "").split(" ").filter(Boolean);
      var caps = (li.getAttribute("data-caps") || "").split(" ").filter(Boolean);
      var proof = proofSlug(li.getAttribute("data-proof") || "");
      var desc = li.querySelector(".desc");
      return {
        li: li,
        tags: tags,
        caps: caps.length ? caps : ["not-scanned"],
        proof: proof,
        mark: li.getAttribute("data-proof") || "",
        text: [
          li.getAttribute("data-name") || "",
          desc ? desc.textContent : "",
          tags.join(" "),
        ].join(" ").toLowerCase(),
      };
    });

    var state = { q: "", proof: "", cap: "", tag: "" };
    var showAllTags = false;

    function readUrl() {
      var p = new URLSearchParams(window.location.search);
      state.q = p.get("q") || "";
      state.proof = p.get("proof") || "";
      state.tag = p.get("tag") || "";
      state.cap = p.get("cap") || "";
      input.value = state.q;
    }

    function writeUrl(push) {
      var p = new URLSearchParams();
      if (state.q) p.set("q", state.q);
      if (state.proof) p.set("proof", state.proof);
      if (state.cap) p.set("cap", state.cap);
      if (state.tag) p.set("tag", state.tag);
      var qs = p.toString();
      var url = window.location.pathname + (qs ? "?" + qs : "") + window.location.hash;
      if (!window.history || !window.history.replaceState) return;
      if (push) window.history.pushState(null, "", url);
      else window.history.replaceState(null, "", url);
    }

    function matchesText(item) {
      var words = state.q.toLowerCase().split(/\s+/).filter(Boolean);
      for (var i = 0; i < words.length; i++) {
        if (item.text.indexOf(words[i]) === -1) return false;
      }
      return true;
    }
    function matchesProof(item) {
      return !state.proof || item.proof === state.proof;
    }
    function matchesTag(item) {
      return !state.tag || item.tags.indexOf(state.tag) !== -1;
    }
    function matchesCap(item) {
      return !state.cap || item.caps.indexOf(state.cap) !== -1;
    }

    // Every proof mark and tag present, with how many modules carry each. The
    // number beside an option is how many modules you would see if you chose it,
    // given the other filters — so it never promises results that are not there.
    function tally(key, other) {
      var all = {};
      items.forEach(function (it) {
        var values = key === "tag" ? it.tags : key === "cap" ? it.caps : [it.proof];
        values.forEach(function (v) {
          if (!all[v]) all[v] = { label: key === "proof" ? (it.mark || "No mark") : v, n: 0, total: 0 };
          all[v].total += 1;
          if (other(it)) all[v].n += 1;
        });
      });
      return all;
    }

    function chip(label, n, pressed, onClick) {
      var b = el("button", "chip");
      b.type = "button";
      b.setAttribute("aria-pressed", pressed ? "true" : "false");
      b.appendChild(el("span", "", label));
      if (n !== null) b.appendChild(el("span", "n", String(n)));
      if (n === 0 && !pressed) b.className += " zero";
      b.addEventListener("click", onClick);
      return b;
    }

    function renderProofs() {
      var t = tally("proof", function (it) { return matchesText(it) && matchesTag(it) && matchesCap(it); });
      // Strongest claim first; "No mark" last.
      var order = ["total", "never_panics"];
      var values = Object.keys(t).sort(function (a, b) {
        var ia = order.indexOf(a), ib = order.indexOf(b);
        if (a === "none") return 1;
        if (b === "none") return -1;
        if (ia !== -1 || ib !== -1) return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
        return a < b ? -1 : 1;
      });
      proofBox.textContent = "";
      proofBox.appendChild(chip("Any", null, !state.proof, function () { set("proof", ""); }));
      values.forEach(function (v) {
        proofBox.appendChild(
          chip(t[v].label, t[v].n, state.proof === v, function () {
            set("proof", state.proof === v ? "" : v);
          })
        );
      });
    }

    function renderTags() {
      var t = tally("tag", function (it) { return matchesText(it) && matchesProof(it) && matchesCap(it); });
      // Most-used across the whole registry first, so the useful ones stay on
      // top as the list grows, and the order does not shuffle as you type.
      // Tags that would show nothing alongside the search and proof filter are
      // left out rather than listed with a 0: at fifty modules they would bury
      // the ones that still apply. The selected tag always stays.
      var values = Object.keys(t)
        .filter(function (v) { return t[v].n > 0 || v === state.tag; })
        .sort(function (a, b) {
          return t[b].total - t[a].total || (a < b ? -1 : 1);
        });
      tagBox.textContent = "";
      tagBox.appendChild(chip("Any", null, !state.tag, function () { set("tag", ""); }));
      values.forEach(function (v, i) {
        if (!showAllTags && i >= TAGS_SHOWN && v !== state.tag) return;
        tagBox.appendChild(
          chip(v, t[v].n, state.tag === v, function () {
            set("tag", state.tag === v ? "" : v);
          })
        );
      });
      // A tag from a link that no module carries: show it, so the reader can
      // see why nothing matches and unselect it.
      if (state.tag && !t[state.tag]) {
        tagBox.appendChild(chip(state.tag, 0, true, function () { set("tag", ""); }));
      }
      if (values.length > TAGS_SHOWN) {
        var more = el(
          "button",
          "chip more",
          showAllTags ? "Fewer tags" : "All " + values.length + " tags"
        );
        more.type = "button";
        more.setAttribute("aria-expanded", showAllTags ? "true" : "false");
        more.addEventListener("click", function () {
          showAllTags = !showAllTags;
          renderTags();
        });
        tagBox.appendChild(more);
      }
    }

    function renderCaps() {
      if (!capBox) return;
      var t = tally("cap", function (it) { return matchesText(it) && matchesProof(it) && matchesTag(it); });
      // Least capable first, in a fixed order, so the list does not shuffle.
      var order = ["pure", "io", "fs", "net", "env", "process", "os", "unsafe", "dialect", "not-scanned"];
      var values = Object.keys(t).sort(function (a, b) {
        var ia = order.indexOf(a), ib = order.indexOf(b);
        return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib) || (a < b ? -1 : 1);
      });
      capBox.textContent = "";
      capBox.appendChild(chip("Any", null, !state.cap, function () { set("cap", ""); }));
      values.forEach(function (v) {
        capBox.appendChild(
          chip(v, t[v].n, state.cap === v, function () {
            set("cap", state.cap === v ? "" : v);
          })
        );
      });
    }

    function apply() {
      var shown = 0;
      items.forEach(function (it) {
        var ok = matchesText(it) && matchesProof(it) && matchesTag(it) && matchesCap(it);
        it.li.hidden = !ok;
        if (ok) shown += 1;
      });
      var filtered = !!(state.q || state.proof || state.cap || state.tag);
      count.textContent = filtered
        ? "Showing " + shown + " of " + items.length + " modules"
        : "All " + items.length + " modules";
      clearTop.hidden = !filtered;
      empty.hidden = shown !== 0;
      list.hidden = shown === 0;
      renderProofs();
      renderCaps();
      renderTags();
    }

    function set(key, value) {
      state[key] = value;
      writeUrl(true);
      apply();
    }

    function clear() {
      state.q = state.proof = state.cap = state.tag = "";
      input.value = "";
      writeUrl(true);
      apply();
      input.focus();
    }

    input.addEventListener("input", function () {
      state.q = input.value.trim();
      writeUrl(false); // typing should not fill the back button with keystrokes
      apply();
    });
    Array.prototype.forEach.call(document.querySelectorAll(".clear"), function (b) {
      b.addEventListener("click", clear);
    });

    // A tag on a module row filters in place rather than reloading. Modifier
    // clicks fall through, so "open in new tab" still gets a real link.
    list.addEventListener("click", function (e) {
      var a = e.target.closest ? e.target.closest("a.tag") : null;
      if (!a || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
      var tag = new URLSearchParams(a.search).get("tag");
      if (!tag) return;
      e.preventDefault();
      set("tag", tag);
      panel.scrollIntoView({ block: "start" });
    });

    window.addEventListener("popstate", function () {
      readUrl();
      apply();
    });

    readUrl();
    panel.hidden = false;
    apply();
  }

  // ---- sort links keep the filters ----------------------------------------
  //
  // The orders are pre-rendered pages (/, /sort/updated/, /sort/name/), so the
  // links work without script. With script, carry the current ?q=&proof=&tag=
  // across, so changing the order does not drop the filter.
  function wireSortLinks() {
    Array.prototype.forEach.call(document.querySelectorAll("a.sort-link"), function (a) {
      a.addEventListener("click", function () {
        a.href = a.pathname + window.location.search + a.hash;
      });
    });
  }

  // ---- new versions --------------------------------------------------------
  //
  // /listed.js, written at deploy time, says when the versions of the last week reached the registry. A version has
  // the mark for 72 hours from then, by the reader's clock, and loses it by itself. It blocks nothing.
  function markNew() {
    var listed = window.LISTED;
    var page = /^\/m\/([^\/]+)\/(index\.html)?$/.exec(window.location.pathname);
    if (!listed || !page) return;
    var now = Date.now() / 1000;
    var table = null;
    Array.prototype.forEach.call(document.querySelectorAll("td:first-child code"), function (code) {
      var key = page[1] + "@" + code.textContent;
      if (!Object.prototype.hasOwnProperty.call(listed, key) || now - listed[key] >= 72 * 3600) return;
      var mark = document.createElement("span");
      mark.className = "pill fresh";
      mark.textContent = "listed less than 72 hours ago";
      var cell = code.closest("td");
      cell.appendChild(document.createTextNode(" "));
      cell.appendChild(mark);
      table = cell.closest("table");
    });
    if (!table) return;
    var note = document.createElement("p");
    note.className = "note";
    note.textContent = "Few have had time to look at a version this new. Bazel doesn't wait by itself: " +
      "it takes a version as soon as you ask for it.";
    table.parentNode.insertBefore(note, table.nextSibling);
  }

  // Tells the stylesheet that script is running; see the .js rules there.
  root.classList.add("js");

  wireToggle();
  wireCopy();
  wireFilters();
  wireSortLinks();
  markNew();
})();
