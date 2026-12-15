// Small progressive enhancements. The app works without JavaScript except the live preview.
document.addEventListener("submit", function (e) {
  var msg = e.target.getAttribute("data-confirm");
  if (msg && !window.confirm(msg)) e.preventDefault();
});

// Auto-apply filters when a dropdown changes
var filters = document.getElementById("filters");
if (filters) filters.querySelectorAll("select").forEach(function (s) {
  s.addEventListener("change", function () { filters.submit(); });
});

// Decision form: prefill the comment with the missing documents when requesting documents
var df = document.getElementById("decision-form");
if (df) {
  var btn = document.getElementById("btn-docs");
  btn.addEventListener("click", function () {
    var ta = df.querySelector("textarea"), missing = df.getAttribute("data-missing");
    if (!ta.value.trim() && missing) ta.value = "Please submit: " + missing + ".";
  });
}

// Live risk preview on the assessment form
window.initPreview = function () {
  var form = document.getElementById("assess-form");
  if (!form) return;
  var empty = document.getElementById("preview-empty"), body = document.getElementById("preview-body");
  var badge = document.getElementById("pv-badge"), marker = document.getElementById("pv-marker");
  var flags = document.getElementById("pv-flags"), list = document.getElementById("pv-factors");
  var timer;

  function render(r) {
    empty.hidden = true; body.hidden = false;
    badge.className = "badge risk-" + r.level.toLowerCase();
    badge.textContent = r.level + " risk · " + r.score + "/100";
    marker.style.left = r.score + "%";
    flags.innerHTML = ""; list.innerHTML = "";
    r.flags.forEach(function (t) { var li = document.createElement("li"); li.textContent = "Critical flag: " + t; flags.appendChild(li); });
    r.factors.forEach(function (f) {
      var li = document.createElement("li");
      li.className = f.points > 0 ? "up" : f.points < 0 ? "down" : "zero";
      var p = document.createElement("span"); p.className = "pts"; p.textContent = (f.points > 0 ? "+" : "") + f.points;
      var t = document.createElement("span"); var b = document.createElement("b"); b.textContent = f.label; t.appendChild(b);
      li.appendChild(p); li.appendChild(t); list.appendChild(li);
    });
  }
  function update() {
    clearTimeout(timer);
    timer = setTimeout(function () {
      fetch(form.getAttribute("data-preview"), {
        method: "POST", body: new FormData(form),
        headers: { "X-CSRF-Token": document.body.getAttribute("data-csrf") }
      }).then(function (r) { return r.json(); }).then(function (r) {
        if (r.ok) render(r); else { empty.hidden = false; body.hidden = true; }
      }).catch(function () {});
    }, 200);
  }
  form.addEventListener("input", update); form.addEventListener("change", update); update();
};
