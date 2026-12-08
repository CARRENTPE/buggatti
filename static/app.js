// Visitor page: records a disclosed visit, then the visitor's consent decision.
(function () {
  "use strict";

  var statusEl = document.getElementById("status");
  var actionsEl = document.getElementById("actions");
  var acceptBtn = document.getElementById("btn-accept");
  var declineBtn = document.getElementById("btn-decline");
  var STORE_KEY = "sel_visit";

  function setStatus(text) { statusEl.textContent = text; }

  function post(url, body) {
    return fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify(body)
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        return { status: res.status, data: data };
      });
    });
  }

  function readStored() {
    try { return JSON.parse(sessionStorage.getItem(STORE_KEY) || "null"); } catch (e) { return null; }
  }
  function store(value) {
    try { sessionStorage.setItem(STORE_KEY, JSON.stringify(value)); } catch (e) { /* ignore */ }
  }

  function showDecided(decision) {
    actionsEl.hidden = true;
    setStatus(decision === "granted"
      ? "Thank you. Your visit and screen resolution were recorded."
      : "Your choice was recorded. Screen resolution was not collected.");
  }

  function decide(decision) {
    var visit = readStored();
    if (!visit) return;
    acceptBtn.disabled = declineBtn.disabled = true;
    var body = { visit_id: visit.id, decision: decision };
    if (decision === "granted") {
      // Collected only after the visitor has read the notice and agreed.
      body.screen_width = Math.round(window.screen.width) || 1;
      body.screen_height = Math.round(window.screen.height) || 1;
    }
    post("/api/consent", body).then(function (r) {
      if (r.status === 200 || r.status === 409) {
        visit.decision = r.status === 200 ? decision : (visit.decision || decision);
        store(visit);
        showDecided(visit.decision);
      } else {
        acceptBtn.disabled = declineBtn.disabled = false;
        setStatus(r.status === 429 ? "Too many requests. Please wait a minute and try again."
                                   : "Could not save your choice. Please try again.");
      }
    }).catch(function () {
      acceptBtn.disabled = declineBtn.disabled = false;
      setStatus("Network error. Please try again.");
    });
  }

  function start() {
    var visit = readStored();
    if (visit && visit.id) {
      // Reload in the same tab: do not create a duplicate record.
      if (visit.decision) { showDecided(visit.decision); return; }
      setStatus("Your visit was recorded. Please choose an option below.");
      actionsEl.hidden = false;
      return;
    }
    var referrer = document.referrer && /^https?:\/\//.test(document.referrer)
      ? document.referrer.slice(0, 2048) : "";
    post("/api/visit", {
      language: (navigator.language || "").slice(0, 35),
      referrer: referrer
    }).then(function (r) {
      if (r.status === 201 && r.data.visit_id) {
        store({ id: r.data.visit_id });
        setStatus("Your visit was recorded at " + r.data.recorded_at + ". Please choose an option below.");
        actionsEl.hidden = false;
      } else if (r.status === 429) {
        setStatus("Too many requests. Please wait a minute and reload.");
      } else {
        setStatus("The visit could not be recorded right now.");
      }
    }).catch(function () {
      setStatus("Network error. The visit could not be recorded.");
    });
  }

  acceptBtn.addEventListener("click", function () { decide("granted"); });
  declineBtn.addEventListener("click", function () { decide("declined"); });
  start();
})();
