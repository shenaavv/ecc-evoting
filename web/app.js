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

async function request(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const payload = await response.json();
  if (!response.ok) {
    throw new Error(payload.error || "Permintaan tidak berhasil.");
  }
  return payload;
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

function renderState(state) {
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
  submitButton.disabled = isClosed || state.has_voted;
  candidateList.querySelectorAll("input").forEach((input) => {
    input.disabled = isClosed || state.has_voted;
  });
  document.querySelector("#admin-card").hidden = !isAdmin || isClosed;
  closeButton.disabled = isClosed;
  closeButton.querySelector("span:first-child").textContent = isClosed
    ? "Pemilihan sudah ditutup"
    : "Tutup & hitung suara";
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
  registerMessage.textContent = "Membuat akun pemilih…";
  registerMessage.classList.remove("is-error");
  try {
    const result = await request("/api/register", {
      method: "POST",
      body: JSON.stringify({
        username: data.get("username"),
        password: data.get("password"),
        confirmation: data.get("confirmation"),
      }),
    });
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
    showMessage("");
  } catch (error) {
    showMessage(error.message, true);
  }
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = new FormData(form);
  const choice = data.get("choice");
  if (choice === null) {
    showMessage("Pilih satu kandidat terlebih dahulu.", true);
    return;
  }

  submitButton.disabled = true;
  showMessage("Membuat bukti dan mengirim surat suara…");
  try {
    const result = await request("/api/vote", {
      method: "POST",
      body: JSON.stringify({ choice: Number(choice) }),
    });
    receiptTimes.set(result.receipt, "BARU SAJA");
    showMessage(`Suara diterima dan terenkripsi. Tanda terima: ${result.receipt.slice(0, 16)}…`);
    form.querySelectorAll('input[name="choice"]').forEach((input) => { input.checked = false; });
    candidateList.querySelectorAll(".candidate-option").forEach((option) => {
      option.classList.remove("is-selected");
    });
    renderState(result.state);
  } catch (error) {
    showMessage(error.message, true);
    await refreshState();
  }
});

closeButton.addEventListener("click", async () => {
  if (!window.confirm("Tutup pemilihan dan hitung semua suara? Tindakan ini tidak dapat dibatalkan.")) {
    return;
  }
  closeButton.disabled = true;
  closeButton.querySelector("span:first-child").textContent = "Memverifikasi tally…";
  showMessage("Semua trustee sedang menghasilkan dekripsi parsial dan bukti audit.");
  try {
    renderState(await request("/api/close", {
      method: "POST",
      body: JSON.stringify({}),
    }));
    showMessage("Tally selesai. Hasil diumumkan dan audit publik berhasil dijalankan.");
    resultsCard.scrollIntoView({ behavior: "smooth", block: "center" });
  } catch (error) {
    showMessage(error.message, true);
    await refreshState();
  }
});

document.querySelector("#download-board").addEventListener("click", async () => {
  try {
    const board = await request("/api/board");
    const blob = new Blob([JSON.stringify(board, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "ecc-evoting-audit.json";
    link.click();
    URL.revokeObjectURL(url);
  } catch (error) {
    showMessage(error.message, true);
  }
});

async function start() {
  try {
    const state = await request("/api/state");
    renderCandidates(state.candidates);
    renderState(state);
    if (state.current_user?.role === "voter" && state.has_voted) {
      showMessage("Akun ini sudah memberikan suara. Terima kasih telah berpartisipasi.");
    }
  } catch (error) {
    showMessage(`Tidak dapat memuat pemilihan: ${error.message}`, true);
  }
}

start();
