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
const STATIC_STORAGE_KEY = "ecc-evoting-pages-v1";
const STATIC_SESSION_KEY = "ecc-evoting-pages-user";
const STATIC_HASH_ROUNDS = 120_000;
let staticMode = false;
let staticData;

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

function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  return Uint8Array.from(hex.match(/.{2}/g) || [], (byte) => Number.parseInt(byte, 16));
}

async function passwordDigest(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const digest = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: hexToBytes(salt),
      iterations: STATIC_HASH_ROUNDS,
      hash: "SHA-256",
    },
    key,
    256,
  );
  return bytesToHex(new Uint8Array(digest));
}

async function addStaticAccount(username, password, role) {
  const salt = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
  staticData.accounts[username] = {
    salt,
    digest: await passwordDigest(password, salt),
    role,
  };
}

function saveStaticData() {
  localStorage.setItem(STATIC_STORAGE_KEY, JSON.stringify(staticData));
}

async function initializeStaticData() {
  const stored = localStorage.getItem(STATIC_STORAGE_KEY);
  if (stored) {
    const data = JSON.parse(stored);
    if (
      data.version !== 1
      || !Array.isArray(data.candidates)
      || !data.accounts
      || !Array.isArray(data.ballots)
    ) {
      throw new Error("Data simulasi di browser tidak valid. Hapus data situs lalu muat ulang.");
    }
    staticData = data;
    return;
  }

  staticData = {
    version: 1,
    election_id: "FP-KRIPTO-PAGES-DEMO",
    candidates: ["Andi", "Budi", "Citra"],
    accounts: {},
    ballots: [],
    closed: false,
  };
  for (let index = 1; index <= 8; index += 1) {
    await addStaticAccount(`pemilih-${String(index).padStart(2, "0")}`, "suara2026", "voter");
  }
  await addStaticAccount("panitia", "panitia2026", "admin");
  saveStaticData();
}

function staticCurrentUser() {
  const username = sessionStorage.getItem(STATIC_SESSION_KEY);
  const account = username ? staticData.accounts[username] : null;
  return account ? { id: username, role: account.role } : null;
}

function staticState() {
  const user = staticCurrentUser();
  const voterCount = Object.values(staticData.accounts)
    .filter((account) => account.role === "voter").length;
  const results = staticData.closed
    ? staticData.candidates.map((candidate, choice) => ({
      candidate,
      votes: staticData.ballots.filter((ballot) => ballot.choice === choice).length,
    }))
    : null;
  return {
    election_id: staticData.election_id,
    candidates: staticData.candidates,
    ballots_cast: staticData.ballots.length,
    eligible_voters: voterCount,
    registration_open: !staticData.closed && staticData.ballots.length === 0,
    status: staticData.closed ? "closed" : "open",
    current_user: user,
    has_voted: Boolean(
      user
      && user.role === "voter"
      && staticData.ballots.some((ballot) => ballot.voter_id === user.id)
    ),
    receipts: staticData.ballots.map((ballot) => ballot.receipt),
    results,
    audit_ok: null,
    static_mode: true,
  };
}

function requireStaticRole(role) {
  const user = staticCurrentUser();
  if (!user) throw new Error("Silakan masuk terlebih dahulu.");
  if (user.role !== role) throw new Error("Akun tidak memiliki izin untuk tindakan ini.");
  return user;
}

async function staticRequest(path, options) {
  const route = path.replace(/^\/+/, "");
  const body = options.body ? JSON.parse(options.body) : {};
  if (route === "api/state") return staticState();
  if (route === "api/login") {
    const username = String(body.username || "").toLowerCase();
    const account = staticData.accounts[username];
    if (!account || await passwordDigest(String(body.password || ""), account.salt) !== account.digest) {
      throw new Error("Nama akun atau kata sandi salah.");
    }
    sessionStorage.setItem(STATIC_SESSION_KEY, username);
    return { state: staticState() };
  }
  if (route === "api/register") {
    const username = String(body.username || "").toLowerCase();
    const password = String(body.password || "");
    if (!/^[a-z0-9._-]{3,24}$/.test(username)) {
      throw new Error("Nama akun harus 3–24 karakter: huruf, angka, titik, garis bawah, atau tanda hubung.");
    }
    if (password.length < 8 || password.length > 128) {
      throw new Error("Kata sandi harus terdiri dari 8–128 karakter.");
    }
    if (password !== body.confirmation) throw new Error("Konfirmasi kata sandi tidak cocok.");
    if (!staticState().registration_open) {
      throw new Error("Pendaftaran ditutup setelah suara pertama masuk.");
    }
    if (staticData.accounts[username]) throw new Error("Nama akun sudah digunakan.");
    await addStaticAccount(username, password, "voter");
    saveStaticData();
    sessionStorage.setItem(STATIC_SESSION_KEY, username);
    return { state: staticState() };
  }
  if (route === "api/logout") {
    sessionStorage.removeItem(STATIC_SESSION_KEY);
    return staticState();
  }
  if (route === "api/vote") {
    const user = requireStaticRole("voter");
    if (staticData.closed) throw new Error("Pemilihan sudah ditutup.");
    if (staticData.ballots.some((ballot) => ballot.voter_id === user.id)) {
      throw new Error("Akun ini sudah memberikan suara.");
    }
    if (!Number.isInteger(body.choice) || body.choice < 0 || body.choice >= staticData.candidates.length) {
      throw new Error("Pilih satu kandidat yang tersedia.");
    }
    const nonce = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
    const hash = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(`${user.id}:${Date.now()}:${nonce}`),
    );
    const receipt = bytesToHex(new Uint8Array(hash));
    staticData.ballots.push({ voter_id: user.id, choice: body.choice, receipt });
    saveStaticData();
    return { receipt, state: staticState() };
  }
  if (route === "api/close") {
    requireStaticRole("admin");
    staticData.closed = true;
    saveStaticData();
    return staticState();
  }
  if (route === "api/board") {
    if (!staticData.closed) throw new Error("Data simulasi tersedia setelah pemilihan ditutup.");
    return {
      mode: "github-pages-browser-simulation",
      warning: "Data browser saja. Tidak ada enkripsi ECC atau audit kriptografi.",
      election_id: staticData.election_id,
      candidates: staticData.candidates,
      ballots: staticData.ballots,
      results: staticState().results,
    };
  }
  throw new Error("Fitur tidak tersedia dalam simulasi GitHub Pages.");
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
  auditStatus.textContent = state.static_mode
    ? "SIMULASI — TANPA AUDIT ECC"
    : state.audit_ok
      ? "AUDIT VALID"
      : "AUDIT GAGAL";
  auditStatus.classList.toggle("is-invalid", state.static_mode || !state.audit_ok);
  resultsCard.hidden = false;
}

function updateModePresentation(state) {
  if (!state.static_mode) return;
  document.querySelector("#deployment-mode").lastChild.nodeValue = " SIMULASI GITHUB PAGES";
  document.querySelector("#eyebrow-label").textContent = "SIMULASI PEMUNGUTAN SUARA";
  document.querySelector("#hero-title-first").textContent = "Simulasi suara,";
  document.querySelector("#hero-title-second").textContent = "di browser.";
  document.querySelector("#hero-description").textContent =
    "Pratinjau statis untuk mencoba alur halaman. Tidak memakai backend atau enkripsi ECC.";
  document.querySelector("#curve-name").textContent = "TIDAK AKTIF";
  document.querySelector("#graphic-tag-top").textContent = "GITHUB PAGES / STATIS";
  document.querySelector("#graphic-tag-bottom").textContent = "TANPA KRIPTOGRAFI ECC";
  document.querySelector("#notice-detail").textContent =
    "Mode Pages hanya simulasi dalam browser: akun, pilihan, dan hasil dapat dilihat atau diubah di perangkat ini.";
  document.querySelector("#security-copy").textContent =
    "Data demo disimpan di browser ini. Jangan masukkan kata sandi pribadi.";
  document.querySelector("#privacy-copy").textContent =
    "Pilihan disimpan di browser dan tidak dienkripsi.";
  document.querySelector("#ledger-foot-copy").textContent = "PAPAN SIMULASI BROWSER";
  document.querySelector("#ledger-intro").textContent =
    "Tanda terima simulasi dibuat lokal dan bukan bukti kriptografis.";
  document.querySelector("#results-kicker").textContent = "03 / HASIL SIMULASI";
  document.querySelector("#principles-kicker").textContent = "BATASAN PRATINJAU STATIS";
  document.querySelector("#principles-heading").textContent = "Bukan sistem pemilu.";
  document.querySelector("#admin-description").textContent =
    "Tutup simulasi untuk menghitung suara yang tersimpan di browser. Hasilnya bukan tally kriptografis.";
  document.querySelector("#download-copy").textContent = "Unduh data simulasi";
  document.querySelector("#principle-secret").textContent =
    "Versi statis tidak memakai EC-ElGamal. Pilihan hanya disimpan lokal untuk demonstrasi.";
  document.querySelector("#principle-proof").textContent =
    "Tidak ada bukti zero-knowledge pada GitHub Pages statis.";
  document.querySelector("#principle-public").textContent =
    "Data dapat diunduh, tetapi tidak memiliki audit kriptografis.";
}

function renderState(state) {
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
  showMessage(staticMode
    ? "Mencatat suara untuk simulasi browser…"
    : "Membuat bukti dan mengirim surat suara…");
  try {
    const result = await request("/api/vote", {
      method: "POST",
      body: JSON.stringify({ choice: Number(choice) }),
    });
    receiptTimes.set(result.receipt, "BARU SAJA");
    showMessage(result.state.static_mode
      ? `Suara dicatat di browser untuk demo. Tanda terima: ${result.receipt.slice(0, 16)}…`
      : `Suara diterima dan terenkripsi. Tanda terima: ${result.receipt.slice(0, 16)}…`);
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
    const blob = new Blob([JSON.stringify(board, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = staticMode ? "ecc-evoting-static-demo.json" : "ecc-evoting-audit.json";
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
  } catch (apiError) {
    try {
      staticMode = true;
      await initializeStaticData();
      const state = staticState();
      renderCandidates(state.candidates);
      renderState(state);
    } catch (error) {
      staticMode = false;
      showMessage(`Tidak dapat memuat simulasi: ${error.message || apiError.message}`, true);
    }
  }
}

start();
