// Progressive enhancement only. The server re-validates everything (C6), so
// disabling or tampering with this file cannot weaken security.
// Loaded as an external file because the CSP (C10) forbids inline scripts.
(function () {
  "use strict";

  // Show/hide password toggle
  document.querySelectorAll(".pw").forEach(function (box) {
    var input = box.querySelector("input");
    var btn = box.querySelector(".toggle");
    if (!input || !btn) return;
    btn.addEventListener("click", function () {
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "Hide" : "Show";
    });
  });

  // Live username/password hints on the register form
  var reg = document.getElementById("register-form");
  if (reg) {
    var u = reg.elements.username, p = reg.elements.password;
    var uh = document.getElementById("user-hint"), ph = document.getElementById("pass-hint");
    var userOk = /^[A-Za-z0-9_.-]{3,30}$/;
    function check() {
      var uv = u.value.trim(), pv = p.value;
      uh.textContent = uv ? (userOk.test(uv) ? "Looks good" : "3-30 characters: letters, digits, _ . -") : "";
      uh.className = "hint " + (uv ? (userOk.test(uv) ? "ok" : "bad") : "");
      ph.textContent = pv ? (pv.length >= 8 ? "Looks good" : (8 - pv.length) + " more character(s) needed") : "";
      ph.className = "hint " + (pv ? (pv.length >= 8 ? "ok" : "bad") : "");
    }
    u.addEventListener("input", check); p.addEventListener("input", check);
  }

  // Note form: character counter + disable button when empty/too long
  var note = document.getElementById("note-body");
  if (note) {
    var max = parseInt(note.getAttribute("maxlength"), 10) || 500;
    var counter = document.getElementById("note-counter");
    var form = note.form, btn = form.querySelector("button[type=submit]");
    function update() {
      var n = note.value.length;
      counter.textContent = n + " / " + max;
      counter.classList.toggle("warn", n > max * 0.9);
      btn.disabled = n === 0 || note.value.trim() === "";
    }
    note.addEventListener("input", update); update();
    // Ctrl/Cmd+Enter submits
    note.addEventListener("keydown", function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter" && !btn.disabled) form.requestSubmit();
    });
  }

  // Filter the user's own notes in the browser (text only, uses textContent: no XSS)
  var filter = document.getElementById("note-filter");
  if (filter) {
    filter.addEventListener("input", function () {
      var q = filter.value.toLowerCase();
      document.querySelectorAll(".note").forEach(function (el) {
        el.hidden = q && el.querySelector(".body").textContent.toLowerCase().indexOf(q) === -1;
      });
    });
  }

  // Dark mode: preference kept in the browser only (try/catch: storage can be blocked)
  var root = document.documentElement, tbtn = document.getElementById("theme-toggle");
  function setTheme(t) { root.setAttribute("data-theme", t); try { localStorage.setItem("theme", t); } catch (e) {} }
  try { var saved = localStorage.getItem("theme");
        if (saved === "dark" || saved === "light") root.setAttribute("data-theme", saved);
        else if (window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches) root.setAttribute("data-theme", "dark"); } catch (e) {}
  if (tbtn) tbtn.addEventListener("click", function () {
    setTheme(root.getAttribute("data-theme") === "dark" ? "light" : "dark"); });

  // Confirm before destructive actions (data-confirm on the form)
  document.querySelectorAll("form[data-confirm]").forEach(function (f) {
    f.addEventListener("submit", function (e) { if (!confirm(f.getAttribute("data-confirm"))) { e.preventDefault(); e.stopImmediatePropagation(); } });
  });

  // Prevent double-submit
  document.querySelectorAll("form").forEach(function (f) {
    f.addEventListener("submit", function () {
      var b = f.querySelector("button[type=submit]");
      if (b) setTimeout(function () { b.disabled = true; }, 0);
    });
  });
})();
