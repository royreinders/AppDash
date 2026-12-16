(function () {
  var t = localStorage.getItem("appdash-theme");
  if (t) document.documentElement.dataset.theme = t;
  var e = new URLSearchParams(location.search).get("e");
  if (e) document.getElementById("err").textContent =
    e === "throttled" ? "Too many attempts. Try again in 15 minutes." : "Wrong username or password.";
})();
