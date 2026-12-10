"use strict";

const form = document.querySelector("#ballot-form");
const loginForm = document.querySelector("#login-form");
const registerForm = document.querySelector("#register-form");
const loginMessage = document.querySelector("#login-message");
const registerMessage = document.querySelector("#register-message");
const loginSubmit = document.querySelector("#login-submit");
const registerSubmit = document.querySelector("#register-submit");
const loginTab = document.querySelector("#login-tab");
const registerTab = document.querySelector("#register-tab");
const candidateList = document.querySelector("#candidate-list");
const voteMessage = document.querySelector("#vote-message");
const adminMessage = document.querySelector("#admin-message");
const submitButton = document.querySelector("#submit-vote");
const closeButton = document.querySelector("#close-election");
const resultsCard = document.querySelector("#results-card");
const receiptList = document.querySelector("#receipt-list");
const ledgerEmpty = document.querySelector("#ledger-empty");
const receiptTimes = new Map();
// staticMode: tidak ada webapp.py (GitHub Pages). Semua rute API dilayani LocalServer di
// docs/simulation.js dengan kriptografi yang sama (F7).
let staticMode = false;
let localServer = null;

// ------------------------------------------------------------ kriptografi di browser (F1)
const EV = window.EVoting;
const CURVE = window.ECC.P256;
const KEY_PREFIX = "ecc-evoting:key:";
const RECEIPT_PREFIX = "ecc-evoting:receipt:";
let currentState = null;
let paramsCache = null;
let keyProblem = "";

function storageName(prefix, electionId, username) {
  return `${prefix}${electionId}:${username}`;
}

/** Kunci privat ECDSA pemilih: dibuat dan disimpan HANYA di browser ini (localStorage). */
function loadVoterKey(electionId, username) {
  const stored = localStorage.getItem(storageName(KEY_PREFIX, electionId, username));
  if (!stored) return null;
  try {
    const d = EV.scFromHex(CURVE, stored);
    return { d, pubHex: EV.ptHex(CURVE, CURVE.mul(d, CURVE.G)) };
  } catch (error) {
    return null;
  }
}

function saveVoterKey(electionId, username, d) {
  localStorage.setItem(storageName(KEY_PREFIX, electionId, username), EV.scHex(CURVE, d));
}

function loadReceipt(electionId, username) {
  try {
    return JSON.parse(localStorage.getItem(storageName(RECEIPT_PREFIX, electionId, username)) || "null");
  } catch (error) {
    return null;
  }
}

function saveReceipt(electionId, username, receipt) {
  localStorage.setItem(storageName(RECEIPT_PREFIX, electionId, username), JSON.stringify(receipt));
}

/** Parameter publik pemilihan. Bukti Schnorr tiap trustee diperiksa di browser, dan PK harus = ΣPK_i. */
async function electionParams() {
  if (paramsCache) return paramsCache;
  const params = await request("/api/params");
  const { PK } = await EV.verifyTrustees(CURVE, params.election_id, params.trustees);
  if (EV.ptHex(CURVE, PK) !== params.pk) {
    throw new Error("Kunci publik pemilihan tidak sama dengan jumlah kunci trustee. Jangan memilih.");
  }
  paramsCache = { params, PK, serverPub: EV.ptNonzero(CURVE, params.server_pub) };
  return paramsCache;
}

/**
 * Pastikan pemilih punya kunci ECDSA di browser ini dan kunci publiknya terdaftar di server.
 * Akun demo mendapat kunci saat login pertama; kunci terikat sekali dan tidak bisa diganti.
 */
async function ensureVoterKey(state) {
  keyProblem = "";
  const user = state.current_user;
  if (!user || user.role !== "voter" || state.status === "closed") return state;
  const local = loadVoterKey(state.election_id, user.id);
  if (state.has_key) {
    if (!local || local.pubHex !== state.public_key) {
      keyProblem = "Kunci privat akun ini tidak ada di browser ini, jadi surat suara tidak bisa "
        + "ditandatangani. Gunakan browser yang dipakai saat pertama kali masuk.";
    }
    return state;
  }
  let d = local ? local.d : null;
  if (d === null) {
    d = EV.generateKeypair(CURVE).d;
    saveVoterKey(state.election_id, user.id, d);
  }
  const publicKey = EV.ptHex(CURVE, CURVE.mul(d, CURVE.G));
  return request("/api/voter-key", { method: "POST", body: JSON.stringify({ public_key: publicKey }) });
}

async function request(path, options = {}) {
  if (staticMode) {
    return staticRequest(path, options);
  }
  const response = await fetch(path.replace(/^\/+/, ""), {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const payload = await response.json();
  if (!response.ok) {
    throw new Error(payload.error || "Permintaan tidak berhasil.");
  }
  return payload;
}

async function staticRequest(path, options) {
  const route = path.replace(/^\/+/, "");
  const body = options.body ? JSON.parse(options.body) : {};
  return localServer.handle(route, body);
}

function makeCandidateOption(name, index) {
  const label = document.createElement("label");
  label.className = "candidate-option";

  const input = document.createElement("input");
  input.type = "radio";
  input.name = "choice";
  input.value = String(index);
  input.required = true;
  input.setAttribute("aria-label", `Pilih ${name}`);

  const initial = document.createElement("span");
  initial.className = "candidate-initial";
  initial.setAttribute("aria-hidden", "true");
  initial.textContent = name.slice(0, 1).toUpperCase();

  const detail = document.createElement("span");
  detail.className = "candidate-detail";
  const candidateName = document.createElement("span");
  candidateName.className = "candidate-name";
  candidateName.textContent = name;
  const description = document.createElement("span");
  description.className = "candidate-description";
  description.textContent = "Kandidat pemilihan ketua umum";
  detail.append(candidateName, description);

  const radio = document.createElement("span");
  radio.className = "candidate-radio";
  radio.setAttribute("aria-hidden", "true");
  label.append(input, initial, detail, radio);
  input.addEventListener("change", () => {
    candidateList.querySelectorAll(".candidate-option").forEach((option) => {
      option.classList.toggle("is-selected", option === label);
    });
  });
  return label;
}

function renderCandidates(names) {
  candidateList.replaceChildren(...names.map(makeCandidateOption));
  document.querySelector("#candidate-count").textContent =
    `${String(names.length).padStart(2, "0")} PILIHAN`;
}

function setAuthMode(mode) {
  const registering = mode === "register";
  loginForm.hidden = registering;
  registerForm.hidden = !registering;
  loginTab.classList.toggle("is-active", !registering);
  loginTab.setAttribute("aria-selected", String(!registering));
  registerTab.classList.toggle("is-active", registering);
  registerTab.setAttribute("aria-selected", String(registering));
  loginMessage.textContent = "";
  registerMessage.textContent = "";
  loginMessage.classList.remove("is-error");
  registerMessage.classList.remove("is-error");
}

function renderReceipts(receipts) {
  const visible = receipts.slice(-6).reverse();
  receiptList.replaceChildren(
    ...visible.map((receipt) => {
      const item = document.createElement("li");
      item.className = "receipt-item";
      const check = document.createElement("span");
      check.className = "receipt-check";
      check.setAttribute("aria-hidden", "true");
      check.textContent = "✓";
      const hash = document.createElement("span");
      hash.className = "receipt-hash";
      hash.textContent = receipt.slice(0, 18);
      hash.title = receipt;
      const timestamp = document.createElement("span");
      timestamp.className = "receipt-time";
      timestamp.textContent = receiptTimes.get(receipt) || "TERCATAT";
      item.append(check, hash, timestamp);
      return item;
    }),
  );
  ledgerEmpty.hidden = receipts.length > 0;
  receiptList.hidden = receipts.length === 0;
  document.querySelector("#receipt-count").textContent = String(receipts.length).padStart(2, "0");
}

function renderResults(state) {
  if (!state.results) {
    resultsCard.hidden = true;
    return;
  }
  const maxVotes = Math.max(1, ...state.results.map((result) => result.votes));
  const resultRows = state.results.map((result, index) => {
    const row = document.createElement("div");
    row.className = "result-row";
    const name = document.createElement("span");
    name.className = "result-name";
    name.textContent = result.candidate;
    const track = document.createElement("div");
    track.className = "result-track";
    track.setAttribute("role", "img");
    track.setAttribute("aria-label", `${result.candidate}: ${result.votes} suara`);
    const bar = document.createElement("div");
    bar.className = "result-bar";
    bar.style.width = `${(result.votes / maxVotes) * 100}%`;
    track.append(bar);
    const votes = document.createElement("span");
    votes.className = "result-votes";
    votes.textContent = String(result.votes).padStart(2, "0");
    row.append(name, track, votes);
    return row;
  });
  document.querySelector("#results-list").replaceChildren(...resultRows);
  document.querySelector("#total-votes").textContent =
    `${state.ballots_cast} suara dihitung`;
  const auditStatus = document.querySelector("#audit-status");
  auditStatus.textContent = state.audit_ok ? "AUDIT VALID" : "AUDIT GAGAL";
  auditStatus.classList.toggle("is-invalid", !state.audit_ok);
  resultsCard.hidden = false;
}

function updateModePresentation(state) {
  if (!state.static_mode) return;
  document.querySelector("#deployment-mode").lastChild.nodeValue = " SIMULASI GITHUB PAGES";
  document.querySelector("#eyebrow-label").textContent = "SIMULASI PENUH DI BROWSER";
  document.querySelector("#hero-title-first").textContent = "Simulasi lengkap,";
  document.querySelector("#hero-title-second").textContent = "di browser.";
  document.querySelector("#hero-description").textContent =
    "Pemilih, server, trustee, dan auditor dijalankan JavaScript di perangkat ini dengan ECC P-256 yang sama "
    + "dengan versi Python.";
  document.querySelector("#graphic-tag-top").textContent = "GITHUB PAGES / P-256";
  document.querySelector("#graphic-tag-bottom").textContent = "SEMUA PERAN, SATU BROWSER.";
  document.querySelector("#notice-detail").textContent =
    "Mode Pages mensimulasikan server dan ketiga trustee di browser ini, termasuk kunci privat mereka. "
    + "Kriptografinya sungguhan, tetapi pemisahan antarpihak tidak.";
  document.querySelector("#security-copy").textContent =
    "Akun, kunci, dan papan simulasi disimpan di browser ini. Jangan masukkan kata sandi pribadi.";
  document.querySelector("#ledger-foot-copy").textContent = "RANTAI HASH AKTIF · SIMULASI";
  document.querySelector("#results-kicker").textContent = "03 / HASIL TERVERIFIKASI · SIMULASI";
  document.querySelector("#admin-description").textContent =
    "Tutup pemilihan untuk menjalankan tally: trustee simulasi mendekripsi total, lalu audit penuh berjalan di browser.";
  document.querySelector("#download-copy").textContent = "Unduh papan (python3 main.py audit)";
}

function renderState(state) {
  currentState = state;
  updateModePresentation(state);
  const user = state.current_user;
  const isAdmin = user?.role === "admin";
  const isClosed = state.status === "closed";
  document.querySelector("#login-panel").hidden = Boolean(user);
  document.querySelector("#dashboard").hidden = !user && !isClosed;
  document.querySelector("#ballot-form").hidden = !user || isAdmin || isClosed;
  document.querySelector("#admin-welcome").hidden = !isAdmin || isClosed;
  document.querySelector("#account-area").hidden = !user;
  document.querySelector("#account-name").textContent = user
    ? `${user.role === "admin" ? "PANITIA" : "PEMILIH"} · ${user.id}`
    : "";
  registerTab.disabled = !state.registration_open;
  document.querySelector("#registration-closed-note").hidden = state.registration_open;
  if (!state.registration_open && !registerForm.hidden) {
    setAuthMode("login");
  }
  document.querySelector("#dashboard-kicker").textContent = isAdmin
    ? "01 / PANEL PANITIA"
    : isClosed && !user
      ? "03 / HASIL TERVERIFIKASI"
      : "01 / SURAT SUARA";
  document.querySelector("#dashboard-title").textContent = isAdmin
    ? "Ringkasan pemilihan."
    : isClosed && !user
      ? "Hasil pemilihan."
      : "Pilih dengan yakin.";
  document.querySelector("#election-code").textContent = state.election_id;
  document.querySelector("#ballots-cast").textContent = String(state.ballots_cast).padStart(2, "0");
  document.querySelector("#eligible-voters").textContent = String(state.eligible_voters).padStart(2, "0");
  const turnout = state.eligible_voters
    ? Math.round((state.ballots_cast / state.eligible_voters) * 100)
    : 0;
  document.querySelector("#turnout-percent").textContent = `${turnout}%`;
  document.querySelector("#turnout-progress").style.width = `${turnout}%`;

  const status = document.querySelector("#election-status");
  status.classList.toggle("is-closed", isClosed);
  status.innerHTML = `<span class="status-indicator"></span> ${isClosed ? "PEMILIHAN DITUTUP" : "PEMILIHAN DIBUKA"}`;

  renderReceipts(state.receipts);
  renderResults(state);
  submitButton.disabled = isClosed || state.has_voted || Boolean(keyProblem);
  candidateList.querySelectorAll("input").forEach((input) => {
    input.disabled = isClosed || state.has_voted || Boolean(keyProblem);
  });
  const keyStatus = document.querySelector("#key-status");
  keyStatus.hidden = !user || isAdmin || isClosed;
  keyStatus.textContent = keyProblem || (state.has_key
    ? "Kunci tanda tangan ECDSA dibuat di browser ini. Server hanya menyimpan kunci publiknya."
    : "");
  keyStatus.classList.toggle("is-error", Boolean(keyProblem));
  document.querySelector("#reset-simulation").hidden = !staticMode;
  document.querySelector("#admin-card").hidden = !isAdmin || isClosed;
  const minBallots = state.min_ballots ?? 0;
  const missing = Math.max(0, minBallots - state.ballots_cast);
  closeButton.disabled = isClosed || missing > 0;
  closeButton.querySelector("span:first-child").textContent = isClosed
    ? "Pemilihan sudah ditutup"
    : "Tutup & hitung suara";
  document.querySelector("#min-ballots-note").textContent = missing > 0
    ? `Tally butuh minimal ${minBallots} suara agar pilihan individu tidak terbuka. Kurang ${missing} suara lagi.`
    : `Ambang minimal ${minBallots} suara sudah terpenuhi.`;
}

function showMessage(message, isError = false) {
  voteMessage.textContent = message;
  voteMessage.classList.toggle("is-error", isError);
  adminMessage.textContent = message;
  adminMessage.classList.toggle("is-error", isError);
}

async function refreshState() {
  renderState(await request("/api/state"));
}

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = new FormData(loginForm);
  loginSubmit.disabled = true;
  loginMessage.textContent = "Memeriksa akun…";
  loginMessage.classList.remove("is-error");
  try {
    const result = await request("/api/login", {
      method: "POST",
      body: JSON.stringify({
        username: data.get("username"),
        password: data.get("password"),
      }),
    });
    document.querySelector("#password").value = "";
    loginMessage.textContent = "";
    renderState(result.state);
    renderState(await ensureVoterKey(result.state));
    if (result.state.current_user.role === "voter" && result.state.has_voted) {
      showMessage("Akun ini sudah memberikan suara. Terima kasih telah berpartisipasi.");
    }
  } catch (error) {
    loginMessage.textContent = error.message;
    loginMessage.classList.add("is-error");
  } finally {
    loginSubmit.disabled = false;
  }
});

loginTab.addEventListener("click", () => setAuthMode("login"));
registerTab.addEventListener("click", () => {
  if (!registerTab.disabled) setAuthMode("register");
});

registerForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = new FormData(registerForm);
  registerSubmit.disabled = true;
  registerMessage.textContent = "Membuat kunci ECDSA di browser dan akun pemilih…";
  registerMessage.classList.remove("is-error");
  try {
    // Kunci privat dibuat di sini dan tidak pernah dikirim; server hanya menerima kunci publik.
    const keypair = EV.generateKeypair(CURVE);
    const result = await request("/api/register", {
      method: "POST",
      body: JSON.stringify({
        username: data.get("username"),
        password: data.get("password"),
        confirmation: data.get("confirmation"),
        public_key: EV.ptHex(CURVE, keypair.pub),
      }),
    });
    saveVoterKey(result.state.election_id, result.state.current_user.id, keypair.d);
    registerForm.reset();
    registerMessage.textContent = "";
    renderState(result.state);
  } catch (error) {
    registerMessage.textContent = error.message;
    registerMessage.classList.add("is-error");
  } finally {
    registerSubmit.disabled = false;
  }
});

document.querySelector("#logout-button").addEventListener("click", async () => {
  try {
    renderState(await request("/api/logout", {
      method: "POST",
      body: JSON.stringify({}),
    }));
    loginForm.reset();
    discardPending();
    showMessage("");
  } catch (error) {
    showMessage(error.message, true);
  }
});

// ------------------------------------------------------------ Benaloh challenge (F8)
// Langkah 1: browser mengenkripsi pilihan dan menampilkan sidik jari ballot.
// Langkah 2: pemilih memilih KIRIM (ditandatangani lalu dikirim) atau AUDIT (r dan pilihan dibuka,
//            dicek ulang, ballot dibuang). Ballot yang sudah dibuka tidak pernah boleh dikirim.
const benalohPanel = document.querySelector("#benaloh-panel");
const castButton = document.querySelector("#cast-ballot");
const auditButton = document.querySelector("#audit-ballot");
const renewButton = document.querySelector("#renew-ballot");
const benalohResult = document.querySelector("#benaloh-result");
let pendingBallot = null;
let lastOpening = null;

function renderBenaloh() {
  benalohPanel.hidden = !pendingBallot;
  if (!pendingBallot) return;
  const name = currentState.candidates[pendingBallot.choice];
  document.querySelector("#ballot-fingerprint").textContent =
    pendingBallot.fingerprint.slice(0, 32).match(/.{4}/g).join(" ");
  document.querySelector("#benaloh-choice").textContent = name;
  castButton.disabled = pendingBallot.spoiled;
  castButton.querySelector("span:first-child").textContent = pendingBallot.spoiled
    ? "Sudah dibuka, tidak bisa dikirim"
    : "Kirim surat suara ini";
  auditButton.disabled = pendingBallot.spoiled;
  renewButton.hidden = !pendingBallot.spoiled;
}

function discardPending() {
  pendingBallot = null;
  lastOpening = null;
  benalohResult.hidden = true;
  renderBenaloh();
}

async function prepareBallot(choice) {
  const user = currentState.current_user;
  const { params, PK } = await electionParams();
  submitButton.disabled = true;
  showMessage("Mengenkripsi pilihan dan membuat bukti zero-knowledge di browser…");
  await EV.yieldToUI();
  try {
    const { body, secret } = await EV.encryptBallot(CURVE, user.id, params.election_id, PK,
      params.candidates.length, choice);
    pendingBallot = { choice, body, secret, fingerprint: await EV.ballotFingerprint(body), spoiled: false };
    benalohResult.hidden = true;
    renderBenaloh();
    showMessage("Surat suara terenkripsi siap. Kirim, atau audit dulu untuk memeriksa perangkat Anda.");
  } finally {
    submitButton.disabled = currentState.has_voted || Boolean(keyProblem);
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = new FormData(form);
  const choice = data.get("choice");
  if (choice === null) {
    showMessage("Pilih satu kandidat terlebih dahulu.", true);
    return;
  }
  try {
    await prepareBallot(Number(choice));
  } catch (error) {
    showMessage(error.message, true);
  }
});

candidateList.addEventListener("change", () => {
  if (pendingBallot) {
    discardPending();
    showMessage("Pilihan berubah: surat suara lama dibuang. Tekan Enkripsi pilihan lagi.");
  }
});

castButton.addEventListener("click", async () => {
  if (!pendingBallot || pendingBallot.spoiled) {
    showMessage("Surat suara yang sudah dibuka (diaudit) tidak boleh dikirim. Buat surat suara baru.", true);
    return;
  }
  const pending = pendingBallot;
  castButton.disabled = true;
  auditButton.disabled = true;
  showMessage("Menandatangani dan mengirim surat suara terenkripsi…");
  try {
    const result = await castEncryptedBallot(pending.body);
    discardPending();
    onVoteAccepted(result);
  } catch (error) {
    showMessage(error.message, true);
    renderBenaloh();
    await refreshState();
  }
});

auditButton.addEventListener("click", async () => {
  if (!pendingBallot) return;
  const pending = pendingBallot;
  pending.spoiled = true; // keacakan akan dibuka -> ballot ini tidak boleh dikirim lagi
  renderBenaloh();
  benalohResult.hidden = false;
  benalohResult.classList.remove("is-error");
  benalohResult.textContent = "Membuka keacakan r dan menghitung ulang (rG, mG + r·PK)…";
  await EV.yieldToUI();
  const { PK } = await electionParams();
  lastOpening = EV.openBallot(CURVE, PK, pending.body, pending.secret);
  const check = await EV.verifyOpening(CURVE, PK, lastOpening);
  const fingerprintOk = check.fingerprint === pending.fingerprint;
  const ok = check.ok && fingerprintOk && check.choice === pending.choice;
  benalohResult.classList.toggle("is-error", !ok);
  benalohResult.replaceChildren();
  const line = document.createElement("p");
  line.textContent = ok
    ? `Cocok: ciphertext untuk ${lastOpening.ballot.cts.length} kandidat berisi pilihan `
      + `${currentState.candidates[check.choice]}, sesuai yang Anda pilih. Surat suara ini sudah dibuang.`
    : `TIDAK COCOK: ${check.ok ? "isi berbeda dari pilihan Anda" : check.reason}. Jangan pakai perangkat ini.`;
  const download = document.createElement("button");
  download.type = "button";
  download.className = "text-button";
  download.textContent = "Unduh data pembukaan (cek: python3 main.py benaloh) ↓";
  download.addEventListener("click", () => downloadJson(lastOpening, "benaloh-pembukaan.json"));
  benalohResult.append(line, download);
  showMessage(ok
    ? "Surat suara yang diaudit sudah dibuang. Buat surat suara baru untuk memilih."
    : "Audit menemukan ketidakcocokan. Jangan kirim surat suara dari perangkat ini.", !ok);
});

renewButton.addEventListener("click", async () => {
  if (!pendingBallot) return;
  const { choice } = pendingBallot;
  discardPending();
  try {
    await prepareBallot(choice);
  } catch (error) {
    showMessage(error.message, true);
  }
});

function downloadJson(data, filename) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

function onVoteAccepted(result) {
  const receiptHash = typeof result.receipt === "string" ? result.receipt : result.receipt.hash;
  receiptTimes.set(receiptHash, "BARU SAJA");
  showMessage(`Suara diterima dan terenkripsi. Tanda terima: ${receiptHash.slice(0, 16)}…`);
  form.querySelectorAll('input[name="choice"]').forEach((input) => { input.checked = false; });
  candidateList.querySelectorAll(".candidate-option").forEach((option) => {
    option.classList.remove("is-selected");
  });
  renderState(result.state);
}

/**
 * F1: surat suara dibuat seluruhnya di browser. Server hanya menerima ciphertext, bukti, dan tanda tangan.
 * Receipt yang dikembalikan diperiksa tanda tangannya lalu disimpan untuk dicek setelah tally.
 */
async function castEncryptedBallot(body) {
  const user = currentState.current_user;
  const { params, serverPub } = await electionParams();
  const key = loadVoterKey(params.election_id, user.id);
  if (!key) throw new Error("Kunci privat pemilih tidak ditemukan di browser ini.");
  const ballot = await EV.signBallot(CURVE, key.d, body);
  const result = await request("/api/vote", { method: "POST", body: JSON.stringify({ ballot }) });
  if (!(await EV.verifyHead(CURVE, serverPub, params.election_id, result.receipt))) {
    throw new Error("Receipt dari server tidak bertanda tangan sah. Simpan bukti ini dan laporkan.");
  }
  saveReceipt(params.election_id, user.id, result.receipt);
  return result;
}

/** Audit universal di browser: unduh papan, ulangi semua pemeriksaan audit.py, cek receipt pemilih. */
async function auditInBrowser() {
  const output = document.querySelector("#browser-audit-result");
  output.hidden = false;
  output.classList.remove("is-error");
  output.textContent = "Mengaudit ulang papan di browser (tanda tangan, bukti ZK, rantai hash, tally)…";
  await EV.yieldToUI();
  try {
    const board = await request("/api/board");
    const user = currentState?.current_user;
    const receipt = user && user.role === "voter" ? loadReceipt(board.election_id, user.id) : null;
    const report = await EV.audit(board, receipt ? [receipt] : []);
    const failed = report.checks.filter(([ok]) => !ok).map(([, label]) => label);
    const receiptNote = receipt
      ? (failed.some((label) => label.startsWith("receipt"))
        ? " Receipt Anda TIDAK ditemukan di papan."
        : ` Receipt Anda (entri #${receipt.size}) ada di papan.`)
      : "";
    output.textContent = report.ok
      ? `Audit di browser VALID: ${report.checks.length} pemeriksaan lolos.${receiptNote}`
      : `Audit di browser GAGAL: ${failed.join("; ")}`;
    output.classList.toggle("is-error", !report.ok);
  } catch (error) {
    output.textContent = `Audit di browser gagal dijalankan: ${error.message}`;
    output.classList.add("is-error");
  }
}

document.querySelector("#browser-audit").addEventListener("click", auditInBrowser);

document.querySelector("#reset-simulation").addEventListener("click", () => {
  if (!localServer || !window.confirm("Hapus seluruh simulasi (akun, kunci, papan) di browser ini?")) return;
  localServer.reset();
  window.location.reload();
});

closeButton.addEventListener("click", async () => {
  if (!window.confirm("Tutup pemilihan dan hitung semua suara? Tindakan ini tidak dapat dibatalkan.")) {
    return;
  }
  closeButton.disabled = true;
  closeButton.querySelector("span:first-child").textContent = "Memverifikasi tally…";
  showMessage(staticMode
    ? "Menghitung hasil simulasi di browser…"
    : "Semua trustee sedang menghasilkan dekripsi parsial dan bukti audit.");
  try {
    renderState(await request("/api/close", {
      method: "POST",
      body: JSON.stringify({}),
    }));
    showMessage(staticMode
      ? "Simulasi selesai. Hasil bukan tally kriptografis."
      : "Tally selesai. Hasil diumumkan dan audit publik berhasil dijalankan.");
    resultsCard.scrollIntoView({ behavior: "smooth", block: "center" });
  } catch (error) {
    showMessage(error.message, true);
    await refreshState();
  }
});

document.querySelector("#download-board").addEventListener("click", async () => {
  try {
    const board = await request("/api/board");
    downloadJson(board, staticMode ? "ecc-evoting-static-demo.json" : "ecc-evoting-audit.json");
  } catch (error) {
    showMessage(error.message, true);
  }
});

async function start() {
  try {
    let state = await request("/api/state");
    renderCandidates(state.candidates);
    renderState(state);
    state = await ensureVoterKey(state);
    renderState(state);
    if (state.current_user?.role === "voter" && state.has_voted) {
      showMessage("Akun ini sudah memberikan suara. Terima kasih telah berpartisipasi.");
    }
  } catch (apiError) {
    try {
      staticMode = true;
      showMessage("Menyiapkan simulasi: membuat kunci trustee dan kunci server di browser…");
      localServer = await window.PagesSimulation.LocalServer.open();
      let state = localServer.state();
      renderCandidates(state.candidates);
      renderState(state);
      state = await ensureVoterKey(state);
      renderState(state);
      showMessage("");
    } catch (error) {
      staticMode = false;
      showMessage(`Tidak dapat memuat simulasi: ${error.message || apiError.message}`, true);
    }
  }
}

start();
