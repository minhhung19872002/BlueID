// Passkeys on the BlueID sign-in pages. Progressive: the pages work without JavaScript (password, codes); this file
// only reveals and drives the passkey buttons. A form marked data-webauthn="get" | "create" fetches its options from
// data-options-url, runs the browser ceremony and posts the result (State + Credential as JSON) with the form.
(function () {
  "use strict";

  function fromB64u(s) {
    var b64 = s.replace(/-/g, "+").replace(/_/g, "/");
    while (b64.length % 4) b64 += "=";
    var bin = atob(b64);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }

  function toB64u(buf) {
    var bytes = new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function decodeOptions(o, mode) {
    o.challenge = fromB64u(o.challenge);
    if (mode === "create") {
      o.user.id = fromB64u(o.user.id);
      (o.excludeCredentials || []).forEach(function (c) { c.id = fromB64u(c.id); });
    } else {
      (o.allowCredentials || []).forEach(function (c) { c.id = fromB64u(c.id); });
    }
    return o;
  }

  function encodeCredential(cred) {
    var r = cred.response;
    var json = { id: cred.id, rawId: toB64u(cred.rawId), type: cred.type, response: { clientDataJSON: toB64u(r.clientDataJSON) } };
    if (r.attestationObject) {
      json.response.attestationObject = toB64u(r.attestationObject);
      json.response.transports = typeof r.getTransports === "function" ? r.getTransports() : [];
    }
    if (r.authenticatorData) {
      json.response.authenticatorData = toB64u(r.authenticatorData);
      json.response.signature = toB64u(r.signature);
      json.response.userHandle = r.userHandle ? toB64u(r.userHandle) : null;
    }
    return JSON.stringify(json);
  }

  function run(form) {
    var mode = form.getAttribute("data-webauthn");
    var error = form.querySelector("[data-webauthn-error]");
    if (error) error.hidden = true;
    fetch(form.getAttribute("data-options-url"), { credentials: "same-origin", headers: { "Accept": "application/json" } })
      .then(function (res) { if (!res.ok) throw new Error("options " + res.status); return res.json(); })
      .then(function (data) {
        var publicKey = decodeOptions(data.publicKey, mode);
        form.querySelector("input[name=State]").value = data.state;
        return mode === "create" ? navigator.credentials.create({ publicKey: publicKey }) : navigator.credentials.get({ publicKey: publicKey });
      })
      .then(function (cred) {
        form.querySelector("input[name=Credential]").value = encodeCredential(cred);
        form.submit();
      })
      .catch(function () { if (error) error.hidden = false; });
  }

  document.addEventListener("DOMContentLoaded", function () {
    if (!window.PublicKeyCredential || !navigator.credentials) return;
    document.querySelectorAll("[data-requires-webauthn]").forEach(function (el) { el.hidden = false; });
    document.querySelectorAll("form[data-webauthn]").forEach(function (form) {
      var start = form.querySelector("[data-webauthn-start]");
      if (start) start.addEventListener("click", function () { run(form); });
    });
  });
})();
