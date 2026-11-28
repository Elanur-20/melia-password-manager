/* Melia Password Manager — front-end logic (no dependencies). */
"use strict";

/* ---------- Secure password generation ---------- */

const CHARSETS = {
  lower: "abcdefghijklmnopqrstuvwxyz",
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digits: "0123456789",
  symbols: "!@#$%^&*()-_=+[]{};:,.<>?",
};
const AMBIGUOUS = /[O0oIl1|]/g;

/** Unbiased random integer in [0, max) using the Web Crypto API. */
function randomInt(max) {
  const limit = Math.floor(0x100000000 / max) * max; // rejection sampling avoids modulo bias
  const buf = new Uint32Array(1);
  do {
    crypto.getRandomValues(buf);
  } while (buf[0] >= limit);
  return buf[0] % max;
}

function generatePassword(length, opts) {
  const pools = Object.keys(CHARSETS)
    .filter((k) => opts[k])
    .map((k) => (opts.avoidAmbiguous ? CHARSETS[k].replace(AMBIGUOUS, "") : CHARSETS[k]));
  if (pools.length === 0) throw new Error("Select at least one character type.");

  // Guarantee at least one character from every selected pool…
  const chars = pools.map((p) => p[randomInt(p.length)]);
  const all = pools.join("");
  while (chars.length < length) chars.push(all[randomInt(all.length)]);

  // …then Fisher–Yates shuffle so those guaranteed characters are not always first.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

/* ---------- Strength estimation ---------- */

const COMMON = new Set([
  "123456", "123456789", "12345678", "12345", "1234567", "password", "password1",
  "qwerty", "qwerty123", "111111", "123123", "abc123", "iloveyou", "admin", "welcome",
  "monkey", "dragon", "football", "letmein", "login", "1q2w3e4r", "000000", "sunshine",
  "princess", "passw0rd", "starwars", "master", "654321", "superman", "666666",
]);

const LEVELS = [
  { min: 0, label: "Very weak", cls: "s0" },
  { min: 28, label: "Weak", cls: "s1" },
  { min: 40, label: "Fair", cls: "s2" },
  { min: 60, label: "Strong", cls: "s3" },
  { min: 80, label: "Very strong", cls: "s4" },
];

function poolSize(pw) {
  let size = 0;
  if (/[a-z]/.test(pw)) size += 26;
  if (/[A-Z]/.test(pw)) size += 26;
  if (/[0-9]/.test(pw)) size += 10;
  if (/[^A-Za-z0-9]/.test(pw)) size += 33;
  return size;
}

function hasSequence(pw) {
  const s = pw.toLowerCase();
  for (let i = 0; i < s.length - 2; i++) {
    const a = s.charCodeAt(i), b = s.charCodeAt(i + 1), c = s.charCodeAt(i + 2);
    if ((b - a === 1 && c - b === 1) || (a - b === 1 && b - c === 1)) return true;
  }
  return false;
}

function evaluateStrength(pw) {
  const tips = [];
  if (!pw) return { bits: 0, level: null, tips };

  let bits = pw.length * Math.log2(poolSize(pw) || 1);

  if (COMMON.has(pw.toLowerCase())) {
    bits = Math.min(bits, 5);
    tips.push("This is one of the most common passwords.");
  }
  if (/(.)\1{2,}/.test(pw)) {
    bits *= 0.75;
    tips.push("Avoid repeating the same character.");
  }
  if (hasSequence(pw)) {
    bits *= 0.85;
    tips.push("Avoid sequences like abc or 123.");
  }
  if (pw.length < 12) tips.push("Use at least 12 characters.");
  if (!/[A-Z]/.test(pw) || !/[a-z]/.test(pw)) tips.push("Mix uppercase and lowercase letters.");
  if (!/[0-9]/.test(pw)) tips.push("Add a number.");
  if (!/[^A-Za-z0-9]/.test(pw)) tips.push("Add a symbol.");

  const level = [...LEVELS].reverse().find((l) => bits >= l.min);
  return { bits: Math.round(bits), level, tips: tips.slice(0, 3) };
}

function crackTime(bits) {
  const seconds = Math.pow(2, bits) / 2 / 1e10; // average case, 10 billion guesses/s
  const units = [
    ["years", 31557600], ["days", 86400], ["hours", 3600], ["minutes", 60], ["seconds", 1],
  ];
  if (seconds < 1) return "instantly";
  if (seconds > 31557600 * 1e9) return "billions of years";
  for (const [name, size] of units) {
    if (seconds >= size) {
      const v = seconds / size;
      return `${v >= 1e6 ? v.toExponential(1) : Math.round(v).toLocaleString("en")} ${name}`;
    }
  }
  return "instantly";
}

function renderStrength(meter, pw) {
  const { bits, level, tips } = evaluateStrength(pw);
  const bar = meter.querySelector(".strength-bar span");
  const label = meter.querySelector(".strength-label");
  const detail = meter.querySelector(".strength-detail");
  const tipList = meter.querySelector(".strength-tips");

  meter.className = "strength " + (level ? level.cls : "is-empty");
  bar.style.width = level ? Math.min(100, Math.max(6, (bits / 100) * 100)) + "%" : "0";
  label.textContent = level ? level.label : "—";
  detail.textContent = level ? `${bits} bits · cracked in ~${crackTime(bits)}` : "";
  tipList.replaceChildren(
    ...tips.map((t) => Object.assign(document.createElement("li"), { textContent: t }))
  );
  return level;
}

function bindStrengthMeters() {
  document.querySelectorAll("[data-strength-for]").forEach((meter) => {
    const input = document.getElementById(meter.dataset.strengthFor);
    if (!input) return;
    const update = () => renderStrength(meter, input.value);
    input.addEventListener("input", update);
    input.addEventListener("change", update);
    update();
  });
}

function refreshStrength(input) {
  input.dispatchEvent(new Event("input"));
}

/* ---------- Breach check (Have I Been Pwned, k-anonymity) ---------- */

async function sha1Hex(text) {
  const digest = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

async function breachCount(password) {
  const hash = await sha1Hex(password);
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);
  const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
    headers: { "Add-Padding": "true" },
  });
  if (!res.ok) throw new Error(`HIBP returned ${res.status}`);
  const text = await res.text();
  for (const line of text.split("\n")) {
    const [s, count] = line.trim().split(":");
    if (s === suffix) return parseInt(count, 10);
  }
  return 0;
}

/* ---------- Helpers ---------- */

function csrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.content : "";
}

async function copyText(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    flashButton(button, "Copied!");
    // Clear the clipboard after 30 s if it still holds our value (best effort).
    setTimeout(async () => {
      try {
        if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText("");
      } catch (_) { /* reading the clipboard may be blocked; ignore */ }
    }, 30000);
  } catch (_) {
    flashButton(button, "Copy failed");
  }
}

function flashButton(button, text) {
  if (!button) return;
  const original = button.dataset.label || button.textContent;
  button.dataset.label = original;
  button.textContent = text;
  setTimeout(() => (button.textContent = original), 1500);
}

function speak(text) {
  if (!("speechSynthesis" in window)) return;
  window.speechSynthesis.cancel();
  window.speechSynthesis.speak(new SpeechSynthesisUtterance(text));
}

/* ---------- Page wiring ---------- */

function initGenerator() {
  const output = document.getElementById("generated");
  if (!output) return;
  const length = document.getElementById("length");
  const lengthValue = document.getElementById("lengthValue");
  const opts = () => ({
    lower: document.getElementById("optLower").checked,
    upper: document.getElementById("optUpper").checked,
    digits: document.getElementById("optDigits").checked,
    symbols: document.getElementById("optSymbols").checked,
    avoidAmbiguous: document.getElementById("optAmbiguous").checked,
  });

  const generate = () => {
    try {
      output.value = generatePassword(parseInt(length.value, 10), opts());
    } catch (err) {
      output.value = "";
      output.placeholder = err.message;
    }
    refreshStrength(output);
  };

  length.addEventListener("input", () => {
    lengthValue.textContent = length.value;
    generate();
  });
  document.querySelectorAll(".checks input").forEach((c) => c.addEventListener("change", generate));
  document.getElementById("generateBtn").addEventListener("click", generate);
  document.getElementById("copyGenerated").addEventListener("click", (e) => {
    if (output.value) copyText(output.value, e.currentTarget);
  });
  generate();
}

function initEvaluator() {
  const input = document.getElementById("customPassword");
  if (!input) return;
  const result = document.getElementById("breachResult");
  const voice = document.getElementById("voiceToggle");
  const meter = document.querySelector('[data-strength-for="customPassword"]');

  let speakTimer;
  input.addEventListener("input", () => {
    result.textContent = "";
    result.className = "breach-result";
    clearTimeout(speakTimer);
    if (voice.checked && input.value) {
      speakTimer = setTimeout(() => {
        const level = evaluateStrength(input.value).level;
        if (level) speak(level.label);
      }, 700);
    }
  });

  document.getElementById("breachBtn").addEventListener("click", async () => {
    if (!input.value) {
      result.textContent = "Type a password first.";
      return;
    }
    result.textContent = "Checking…";
    try {
      const count = await breachCount(input.value);
      if (count > 0) {
        result.textContent = `⚠️ Found in ${count.toLocaleString("en")} data breaches. Do not use this password.`;
        result.className = "breach-result bad";
      } else {
        result.textContent = "✅ Not found in any known data breach.";
        result.className = "breach-result good";
      }
      if (voice.checked) speak(count > 0 ? "This password has been leaked" : "Not found in breaches");
    } catch (err) {
      result.textContent = "Could not reach the breach database. Check your connection.";
      result.className = "breach-result";
    }
    renderStrength(meter, input.value);
  });
}

function initCommon() {
  // Show / hide password fields
  document.querySelectorAll(".js-toggle-visibility").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = document.getElementById(btn.dataset.target);
      const hidden = input.type === "password";
      input.type = hidden ? "text" : "password";
      btn.textContent = hidden ? "Hide" : "Show";
    });
  });

  // "Generate" button inside vault forms
  document.querySelectorAll(".js-fill-generated").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = document.getElementById(btn.dataset.target);
      input.value = generatePassword(20, { lower: true, upper: true, digits: true, symbols: true });
      input.type = "text";
      const toggle = document.querySelector(`.js-toggle-visibility[data-target="${input.id}"]`);
      if (toggle) toggle.textContent = "Hide";
      refreshStrength(input);
    });
  });

  // Confirm before destructive form submissions
  document.querySelectorAll("form.js-confirm").forEach((form) => {
    form.addEventListener("submit", (e) => {
      if (!window.confirm(form.dataset.confirm || "Are you sure?")) e.preventDefault();
    });
  });

  bindStrengthMeters();
}

function initVault() {
  const search = document.getElementById("vaultSearch");
  if (!search) return;

  async function fetchPassword(url) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "X-CSRFToken": csrfToken() },
      credentials: "same-origin",
    });
    if (!res.ok) throw new Error("Request failed");
    return (await res.json()).password;
  }

  document.querySelectorAll(".js-reveal").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const secret = btn.closest("tr").querySelector(".secret");
      if (secret.dataset.masked === "false") {
        secret.textContent = "••••••••••";
        secret.dataset.masked = "true";
        btn.textContent = "Show";
        return;
      }
      try {
        secret.textContent = await fetchPassword(btn.dataset.url);
        secret.dataset.masked = "false";
        btn.textContent = "Hide";
        // Re-mask automatically after 20 seconds
        setTimeout(() => {
          if (secret.dataset.masked === "false") btn.click();
        }, 20000);
      } catch (_) {
        flashButton(btn, "Error");
      }
    });
  });

  document.querySelectorAll(".js-copy").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        copyText(await fetchPassword(btn.dataset.url), btn);
      } catch (_) {
        flashButton(btn, "Error");
      }
    });
  });

  const rows = [...document.querySelectorAll(".vault-table tbody tr")];
  const noResults = document.getElementById("noResults");
  search.addEventListener("input", () => {
    const q = search.value.trim().toLowerCase();
    let visible = 0;
    rows.forEach((row) => {
      const match = row.dataset.search.includes(q);
      row.hidden = !match;
      if (match) visible++;
    });
    if (noResults) noResults.hidden = visible !== 0;
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initCommon();
  initGenerator();
  initEvaluator();
  initVault();
});
