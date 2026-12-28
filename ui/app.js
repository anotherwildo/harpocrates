"use strict";

const T = window.__TAURI__;
const invoke = T.core.invoke;
const dlg = T.dialog;

const $ = (sel) => document.querySelector(sel);
const state = { keys: [], encInput: null, encOutput: null, decInput: null, decOutput: null, selected: new Set() };

// ---------- helpers ----------
function toast(msg, kind = "ok") {
  const t = $("#toast");
  t.textContent = msg;
  t.className = `toast show ${kind}`;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => (t.className = "toast"), kind === "err" ? 6000 : 3500);
}
async function busy(text, fn) {
  $("#busy-text").textContent = text;
  $("#busy").classList.add("show");
  try { return await fn(); } finally { $("#busy").classList.remove("show"); }
}
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtFp = (fp) => fp.match(/.{1,4}/g).join(" ");
const fmtDate = (s) => new Date(s * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
const baseName = (p) => p.split(/[\\/]/).pop();
function splitUid(uid) {
  const m = uid.match(/^(.*?)\s*<([^>]+)>\s*$/);
  return m ? { name: m[1] || m[2], email: m[1] ? m[2] : "" } : { name: uid, email: "" };
}

// ---------- tabs ----------
document.querySelectorAll(".tab").forEach((b) =>
  b.addEventListener("click", () => showTab(b.dataset.tab))
);
function showTab(name) {
  document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${name}`));
  if (name === "encrypt") renderRecipients();
}
const activeTab = () => document.querySelector(".tab.active").dataset.tab;

// ---------- keys ----------
async function loadKeys() {
  state.keys = await invoke("list_keys");
  renderKeys();
  renderRecipients();
}

// Your certification of the name shown for this key, if any.
const certification = (k) => k.identities.find((i) => i.user_id === k.primary_user_id)?.certification;

function renderKeys() {
  const list = $("#key-list");
  if (!state.keys.length) {
    list.innerHTML = `<div class="empty"><strong>No keys yet</strong>Create your own key pair, or import someone's public key so you can encrypt files to them.</div>`;
    return;
  }
  const now = Date.now() / 1000;
  list.innerHTML = state.keys.map((k) => {
    const { name, email } = splitUid(k.primary_user_id);
    const expired = k.expires && k.expires < now;
    const cert = certification(k);
    const badges = [
      k.has_secret ? `<span class="badge secret">Your key · secret + public</span>` : `<span class="badge">Public key</span>`,
      `<span class="badge">${esc(k.algorithm)}</span>`,
      `<span class="badge">Created ${fmtDate(k.created)}</span>`,
      k.expires ? `<span class="badge ${expired ? "bad" : ""}">${expired ? "Expired" : "Expires"} ${fmtDate(k.expires)}</span>` : `<span class="badge">No expiry</span>`,
      k.revoked ? `<span class="badge bad">Revoked</span>` : "",
      k.has_secret && !k.has_passphrase ? `<span class="badge bad">No passphrase</span>` : "",
      !cert ? "" : cert.expired
        ? `<span class="badge bad">Your certification expired ${fmtDate(cert.expires)}</span>`
        : `<span class="badge good">Certified by you${cert.expires ? ` until ${fmtDate(cert.expires)}` : ""}</span>`,
      !k.can_encrypt && !k.revoked && !expired ? `<span class="badge bad">Can't encrypt</span>` : "",
    ].join("");
    return `<div class="key" data-fp="${k.fingerprint}">
      <div>
        <div class="key-name">${esc(name)}</div>
        ${email ? `<div class="key-email">${esc(email)}</div>` : ""}
        <div class="fp">${fmtFp(k.fingerprint)}</div>
        <div class="badges">${badges}</div>
      </div>
      <div class="key-actions">
        <button class="btn small" data-act="copy">Copy public key</button>
        <button class="btn small" data-act="export">Export public…</button>
        ${k.has_secret ? `<button class="btn small" data-act="export-secret">Back up secret…</button>` : ""}
        ${k.has_secret && !k.revoked ? `<button class="btn small" data-act="expiry">Change expiry…</button>` : ""}
        ${k.has_secret ? `<button class="btn small" data-act="passphrase">${k.has_passphrase ? "Change" : "Add"} passphrase…</button>` : ""}
        ${!k.has_secret && !k.revoked && !expired ? `<button class="btn small" data-act="certify">${cert ? "Certify again…" : "Certify…"}</button>` : ""}
        <button class="btn small danger" data-act="delete">Delete</button>
      </div>
    </div>`;
  }).join("");
}

$("#key-list").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-act]");
  if (!btn) return;
  const fp = btn.closest(".key").dataset.fp;
  const key = state.keys.find((k) => k.fingerprint === fp);
  const label = splitUid(key.primary_user_id).name;
  try {
    switch (btn.dataset.act) {
      case "copy": {
        const text = await invoke("export_public", { fingerprint: fp });
        await navigator.clipboard.writeText(text);
        toast("Public key copied to clipboard");
        break;
      }
      case "export": {
        const path = await dlg.save({ defaultPath: `${safeName(label)}-public.asc`, filters: [{ name: "Armored key", extensions: ["asc"] }] });
        if (!path) return;
        await invoke("export_key_file", { fingerprint: fp, path, secret: false });
        toast(`Saved ${baseName(path)}`);
        break;
      }
      case "export-secret": {
        const ok = await dlg.ask(
          "This file contains your SECRET key (still protected by your passphrase). Keep it somewhere safe and never share it.",
          { title: "Back up secret key", kind: "warning", okLabel: "Continue", cancelLabel: "Cancel" }
        );
        if (!ok) return;
        const path = await dlg.save({ defaultPath: `${safeName(label)}-SECRET.asc`, filters: [{ name: "Armored key", extensions: ["asc"] }] });
        if (!path) return;
        await invoke("export_key_file", { fingerprint: fp, path, secret: true });
        toast(`Secret key backed up to ${baseName(path)}`);
        break;
      }
      case "expiry":
        openExpiry(key);
        break;
      case "passphrase":
        openPassphrase(key);
        break;
      case "certify":
        openCertify(key);
        break;
      case "delete": {
        const msg = key.has_secret
          ? `Delete "${label}" including its SECRET key? Files encrypted to this key can never be opened again unless you have a backup.`
          : `Delete the public key for "${label}"?`;
        const ok = await dlg.ask(msg, { title: "Delete key", kind: "warning", okLabel: "Delete", cancelLabel: "Cancel" });
        if (!ok) return;
        await invoke("delete_key", { fingerprint: fp });
        state.selected.delete(fp);
        await loadKeys();
        toast("Key deleted");
        break;
      }
    }
  } catch (err) {
    toast(String(err), "err");
  }
});
const safeName = (s) => s.replace(/[^\w.-]+/g, "_").replace(/^_+|_+$/g, "") || "key";

// New key
$("#btn-new").addEventListener("click", () => {
  ["#nk-name", "#nk-email", "#nk-pass", "#nk-pass2"].forEach((s) => ($(s).value = ""));
  $("#nk-error").textContent = "";
  updateMeter();
  $("#dlg-new").showModal();
  $("#nk-name").focus();
});
$("#nk-pass").addEventListener("input", updateMeter);
const PASS_RULE = "Use a passphrase of at least 8 characters (a short sentence is best).";
// Enter in any field means "Generate" (not the first button, Cancel).
$("#form-new").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && e.target.tagName === "INPUT") { e.preventDefault(); $("#nk-go").click(); }
});
function updateMeter() { drawMeter("#nk-pass", "#nk-meter"); }
function drawMeter(input, meter) {
  const p = $(input).value;
  let score = Math.min(p.length / 20, 1) * 60;
  score += [/[a-z]/, /[A-Z]/, /\d/, /[^\w]/, /\s/].filter((r) => r.test(p)).length * 8;
  score = Math.min(score, 100);
  const m = $(meter);
  m.style.width = `${score}%`;
  m.style.background = score < 40 ? "var(--danger)" : score < 70 ? "var(--gold)" : "var(--ok)";
}
$("#nk-go").addEventListener("click", async (e) => {
  e.preventDefault();
  const name = $("#nk-name").value.trim();
  const email = $("#nk-email").value.trim();
  const pass = $("#nk-pass").value;
  const err = $("#nk-error");
  if (!name && !email) return (err.textContent = "Enter a name or email.");
  if (pass.length < 8) return (err.textContent = PASS_RULE);
  if (pass !== $("#nk-pass2").value) return (err.textContent = "The passphrases don't match.");
  $("#dlg-new").close();
  try {
    const years = Number($("#nk-years").value);
    const kind = $("#nk-kind").value;
    const info = await busy(kind === "Rsa4k" ? "Generating RSA key (this can take a while)…" : "Generating key…", () =>
      invoke("generate_key", { req: { name, email, passphrase: pass, kind, yearsValid: years || null } })
    );
    await loadKeys();
    toast(`Created key for ${info.primary_user_id}. Back it up from the Keys list!`);
  } catch (e2) {
    toast(String(e2), "err");
  } finally {
    $("#nk-pass").value = $("#nk-pass2").value = "";
  }
});

// Change expiry
function openExpiry(key) {
  const { name, email } = splitUid(key.primary_user_id);
  state.expiryFp = key.fingerprint;
  $("#ex-name").textContent = email ? `${name} <${email}>` : name;
  $("#ex-current").textContent = !key.expires ? "Doesn't expire now"
    : `${key.expires < Date.now() / 1000 ? "Expired" : "Expires"} ${fmtDate(key.expires)}`;
  $("#ex-years").value = "3";
  $("#ex-pass").value = $("#ex-error").textContent = "";
  $("#dlg-expiry").showModal();
  $("#ex-pass").focus();
}
$("#form-expiry").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && e.target.tagName === "INPUT") { e.preventDefault(); $("#ex-go").click(); }
});
$("#dlg-expiry").addEventListener("close", () => ($("#ex-pass").value = ""));
$("#ex-go").addEventListener("click", async (e) => {
  e.preventDefault();
  const go = $("#ex-go");
  if (go.disabled) return;
  $("#ex-error").textContent = "";
  go.disabled = true;
  try {
    const info = await invoke("set_expiration", {
      fingerprint: state.expiryFp, passphrase: $("#ex-pass").value, yearsValid: Number($("#ex-years").value) || null,
    });
    $("#dlg-expiry").close();
    await loadKeys();
    toast(`${info.expires ? `Key now expires ${fmtDate(info.expires)}` : "Key no longer expires"}. Share your public key again.`);
  } catch (err) {
    $("#ex-error").textContent = String(err);
  } finally {
    go.disabled = false;
  }
});

// Add or change a passphrase
function updatePassMeter() { drawMeter("#pp-new", "#pp-meter"); }
function clearPassphrases() {
  ["#pp-old", "#pp-new", "#pp-new2"].forEach((s) => ($(s).value = ""));
  updatePassMeter();
}
function openPassphrase(key) {
  state.passFp = key.fingerprint;
  $("#pp-title").textContent = key.has_passphrase ? "Change passphrase" : "Add a passphrase";
  $("#pp-name").textContent = key.primary_user_id;
  $("#pp-old-row").hidden = !key.has_passphrase;
  $("#pp-error").textContent = "";
  clearPassphrases();
  $("#dlg-pass").showModal();
  $(key.has_passphrase ? "#pp-old" : "#pp-new").focus();
}
$("#pp-new").addEventListener("input", updatePassMeter);
$("#form-pass").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && e.target.tagName === "INPUT") { e.preventDefault(); $("#pp-go").click(); }
});
$("#dlg-pass").addEventListener("close", clearPassphrases);
$("#pp-go").addEventListener("click", async (e) => {
  e.preventDefault();
  const go = $("#pp-go");
  const err = $("#pp-error");
  const next = $("#pp-new").value;
  if (go.disabled) return;
  if (next.length < 8) return (err.textContent = PASS_RULE);
  if (next !== $("#pp-new2").value) return (err.textContent = "The passphrases don't match.");
  err.textContent = "";
  go.disabled = true;
  try {
    await invoke("set_passphrase", { fingerprint: state.passFp, current: $("#pp-old").value, new: next });
    $("#dlg-pass").close();
    await loadKeys();
    toast("Passphrase saved. Make a new backup of your secret key.");
  } catch (e2) {
    err.textContent = String(e2);
  } finally {
    go.disabled = false;
  }
});

// Certify someone's key
function openCertify(key) {
  const now = Date.now() / 1000;
  const mine = state.keys.filter((k) => k.has_secret && !k.revoked && !(k.expires && k.expires < now));
  if (!mine.length) return toast("To certify keys, you need a key pair of your own that hasn't expired.", "err");
  state.certifyFp = key.fingerprint;
  $("#ct-fp").textContent = fmtFp(key.fingerprint);
  $("#ct-ids").innerHTML = key.identities.filter((i) => !i.revoked).map((i) => {
    const c = i.certification;
    const note = !c ? "" : c.expired ? " (your certification expired)" : " (certified by you)";
    return `<label class="check"><input type="checkbox" value="${esc(i.user_id)}" checked /> <span>${esc(i.user_id)}<span class="muted">${note}</span></span></label>`;
  }).join("");
  $("#ct-signer").innerHTML = mine.map((k) => `<option value="${k.fingerprint}">${esc(k.primary_user_id)}</option>`).join("");
  const before = certification(key)?.by;
  if (mine.some((k) => k.fingerprint === before)) $("#ct-signer").value = before;
  $("#ct-years").value = "0";
  $("#ct-share").checked = false;
  $("#ct-pass").value = $("#ct-error").textContent = "";
  $("#dlg-certify").showModal();
  $("#ct-pass").focus();
}
$("#form-certify").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && e.target.tagName === "INPUT") { e.preventDefault(); $("#ct-go").click(); }
});
$("#dlg-certify").addEventListener("close", () => ($("#ct-pass").value = ""));
$("#ct-go").addEventListener("click", async (e) => {
  e.preventDefault();
  const go = $("#ct-go");
  if (go.disabled) return;
  $("#ct-error").textContent = "";
  go.disabled = true;
  try {
    await invoke("certify_key", {
      fingerprint: state.certifyFp,
      signer: $("#ct-signer").value,
      passphrase: $("#ct-pass").value,
      options: {
        userIds: [...document.querySelectorAll("#ct-ids input:checked")].map((i) => i.value),
        yearsValid: Number($("#ct-years").value) || null,
        share: $("#ct-share").checked,
      },
    });
    $("#dlg-certify").close();
    await loadKeys();
    toast("Key certified");
  } catch (err) {
    $("#ct-error").textContent = String(err);
  } finally {
    go.disabled = false;
  }
});

// Import
$("#btn-import").addEventListener("click", async () => {
  const path = await dlg.open({ multiple: false, filters: [{ name: "OpenPGP keys", extensions: ["asc", "gpg", "pgp", "key", "pub"] }, { name: "All files", extensions: ["*"] }] });
  if (path) importFile(path);
});
async function importFile(path) {
  try {
    const got = await invoke("import_keys_file", { path });
    await loadKeys();
    toast(`Imported ${got.length} key${got.length === 1 ? "" : "s"}: ${got.map((k) => splitUid(k.primary_user_id).name).join(", ")}`);
  } catch (e) {
    toast(String(e), "err");
  }
}
$("#btn-paste").addEventListener("click", () => {
  $("#paste-text").value = "";
  $("#paste-error").textContent = "";
  $("#dlg-paste").showModal();
});
$("#paste-go").addEventListener("click", async (e) => {
  e.preventDefault();
  try {
    const got = await invoke("import_keys_text", { text: $("#paste-text").value });
    $("#dlg-paste").close();
    await loadKeys();
    toast(`Imported ${got.length} key${got.length === 1 ? "" : "s"}`);
  } catch (err) {
    $("#paste-error").textContent = String(err);
  }
});

// ---------- encrypt ----------
function renderRecipients() {
  const box = $("#recipients");
  const usable = state.keys.filter((k) => k.can_encrypt);
  if (!usable.length) {
    box.innerHTML = `<div class="empty" style="padding:20px">No usable keys. Create or import one on the Keys tab.</div>`;
  } else {
    // Default: select your own key(s) so you can always open what you encrypt.
    if (!state.selected.size) usable.filter((k) => k.has_secret).forEach((k) => state.selected.add(k.fingerprint));
    box.innerHTML = usable.map((k) => {
      const { name, email } = splitUid(k.primary_user_id);
      return `<label class="recipient">
        <input type="checkbox" value="${k.fingerprint}" ${state.selected.has(k.fingerprint) ? "checked" : ""}/>
        <div class="recipient-main">
          <div>${esc(name)} ${email ? `<span class="muted">&lt;${esc(email)}&gt;</span>` : ""} ${k.has_secret ? `<span class="badge secret">you</span>` : ""}</div>
          <div class="fp">${fmtFp(k.fingerprint)}</div>
        </div>
      </label>`;
    }).join("");
  }
  updateEncrypt();
}
$("#recipients").addEventListener("change", (e) => {
  if (e.target.type !== "checkbox") return;
  e.target.checked ? state.selected.add(e.target.value) : state.selected.delete(e.target.value);
  updateEncrypt();
});
$("#enc-pick").addEventListener("click", async () => {
  const p = await dlg.open({ multiple: false });
  if (p) setEncInput(p);
});
function setEncInput(p) {
  state.encInput = p;
  state.encOutput = p + ($("#enc-armor").checked ? ".asc" : ".gpg");
  $("#enc-input-label").textContent = p;
  $("#enc-drop").classList.add("has");
  updateEncrypt();
}
$("#enc-armor").addEventListener("change", () => {
  if (!state.encOutput) return;
  state.encOutput = state.encOutput.replace(/\.(gpg|asc)$/, "") + ($("#enc-armor").checked ? ".asc" : ".gpg");
  updateEncrypt();
});
$("#enc-output-change").addEventListener("click", async () => {
  const p = await dlg.save({ defaultPath: state.encOutput });
  if (p) { state.encOutput = p; updateEncrypt(); }
});
function updateEncrypt() {
  $("#enc-output").textContent = state.encOutput || "—";
  $("#enc-output-change").disabled = !state.encInput;
  const valid = new Set(state.keys.filter((k) => k.can_encrypt).map((k) => k.fingerprint));
  const n = [...state.selected].filter((f) => valid.has(f)).length;
  $("#enc-go").disabled = !state.encInput || n === 0;
  $("#enc-go").textContent = n > 1 ? `Encrypt for ${n} recipients` : "Encrypt";
}
$("#enc-go").addEventListener("click", async () => {
  const valid = new Set(state.keys.filter((k) => k.can_encrypt).map((k) => k.fingerprint));
  const recipients = [...state.selected].filter((f) => valid.has(f));
  if (!recipients.some((f) => state.keys.find((k) => k.fingerprint === f)?.has_secret)) {
    const ok = await dlg.ask("You didn't include your own key, so you won't be able to open this file yourself. Continue?", { title: "Encrypt", kind: "warning" });
    if (!ok) return;
  }
  try {
    await busy("Encrypting…", () =>
      invoke("encrypt_file", { input: state.encInput, output: state.encOutput, recipients, armor: $("#enc-armor").checked })
    );
    toast(`Encrypted → ${baseName(state.encOutput)}`);
  } catch (e) {
    toast(String(e), "err");
  }
});

// ---------- decrypt ----------
$("#dec-pick").addEventListener("click", async () => {
  const p = await dlg.open({ multiple: false, filters: [{ name: "Encrypted", extensions: ["gpg", "pgp", "asc"] }, { name: "All files", extensions: ["*"] }] });
  if (p) setDecInput(p);
});
async function setDecInput(p) {
  state.decInput = p;
  state.decOutput = await invoke("suggest_decrypted_name", { input: p });
  $("#dec-input-label").textContent = p;
  $("#dec-drop").classList.add("has");
  updateDecrypt();
}
$("#dec-output-change").addEventListener("click", async () => {
  const p = await dlg.save({ defaultPath: state.decOutput });
  if (p) { state.decOutput = p; updateDecrypt(); }
});
$("#dec-pass").addEventListener("input", updateDecrypt);
$("#dec-pass").addEventListener("keydown", (e) => { if (e.key === "Enter" && !$("#dec-go").disabled) $("#dec-go").click(); });
function updateDecrypt() {
  $("#dec-output").textContent = state.decOutput || "—";
  $("#dec-output-change").disabled = !state.decInput;
  $("#dec-go").disabled = !state.decInput; // keys without a passphrase need none
}
$("#dec-go").addEventListener("click", async () => {
  try {
    const info = await busy("Decrypting…", () =>
      invoke("decrypt_file", { input: state.decInput, output: state.decOutput, passphrase: $("#dec-pass").value })
    );
    const k = state.keys.find((k) => k.fingerprint === info.decrypted_with);
    $("#dec-pass").value = "";
    updateDecrypt();
    toast(`Decrypted → ${baseName(info.output)}${k ? ` (with ${splitUid(k.primary_user_id).name}'s key)` : ""}`);
  } catch (e) {
    toast(String(e), "err");
  }
});

// ---------- drag and drop (native paths) ----------
(async () => {
  const wv = T.webview.getCurrentWebview();
  await wv.onDragDropEvent((ev) => {
    const tab = activeTab();
    const zone = tab === "encrypt" ? $("#enc-drop") : tab === "decrypt" ? $("#dec-drop") : null;
    const { type, paths } = ev.payload;
    if (type === "over" || type === "enter") zone?.classList.add("over");
    else zone?.classList.remove("over");
    if (type !== "drop" || !paths?.length) return;
    const p = paths[0];
    if (tab === "encrypt") setEncInput(p);
    else if (tab === "decrypt") setDecInput(p);
    else importFile(p); // dropping a key file on the Keys tab imports it
  });
})();

// ---------- start ----------
(async () => {
  try {
    $("#keys-dir").textContent = `Keys are stored in ${await invoke("keys_dir")}`;
    await loadKeys();
  } catch (e) {
    toast(String(e), "err");
  }
})();
