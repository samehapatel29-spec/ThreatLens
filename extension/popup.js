document.getElementById("scanBtn").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const rawUrl = tab.url || "";
  const resultDiv = document.getElementById("result");

  if (!rawUrl.startsWith("http")) {
    resultDiv.className = "warn";
    resultDiv.style.display = "block";
    resultDiv.innerHTML = "<strong>System Page</strong><br>Cannot scan internal browser pages.";
    return;
  }

  const url = new URL(rawUrl);
  const host = url.hostname.toLowerCase();
  const full = rawUrl.toLowerCase();
  const flags = [];
  let score = 0;

  // 1. Check HTTPS
  if (url.protocol !== "https:") {
    score += 2;
    flags.push("Not using HTTPS (unencrypted connection)");
  }

  // 2. Check if URL uses a raw IP address
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    score += 3;
    flags.push("Uses a raw IP address instead of a domain");
  }

  // 3. Check for '@' symbol (common trick to hide real destination)
  if (rawUrl.includes("@")) {
    score += 3;
    flags.push("Contains '@' symbol (possible URL masking)");
  }

  // 4. Check URL shorteners
  const shorteners = ["bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "shorturl.at"];
  if (shorteners.some((s) => host === s || host.endsWith("." + s))) {
    score += 2;
    flags.push("Shortened URL (hides actual destination)");
  }

  // 5. Check suspicious keywords
  const keywords = ["login", "verify", "update-account", "bank", "kyc", "free-gift", "urgent", "password", "claim"];
  const foundKeywords = keywords.filter((k) => full.includes(k));
  if (foundKeywords.length > 0 && !host.endsWith("google.com") && !host.endsWith("github.com")) {
    score += 1;
    flags.push(`Suspicious keyword(s): ${foundKeywords.join(", ")}`);
  }

  // 6. Too many subdomains (e.g., login.secure.bank.fake.com)
  if (host.split(".").length > 4) {
    score += 2;
    flags.push("Unusually high number of subdomains");
  }

  // 7. Very long URL
  if (rawUrl.length > 100) {
    score += 1;
    flags.push("Unusually long URL");
  }

  // Render result
  let statusClass = "safe";
  let statusTitle = "✅ Looks Safe";
  if (score >= 4) {
    statusClass = "danger";
    statusTitle = "🚨 High Risk / Likely Scam";
  } else if (score >= 1) {
    statusClass = "warn";
    statusTitle = "⚠️ Suspicious — Proceed Carefully";
  }

  resultDiv.className = statusClass;
  resultDiv.style.display = "block";
  resultDiv.innerHTML = `
    <strong>${statusTitle}</strong><br>
    <small>Domain: ${host} (Risk Score: ${score})</small>
    ${flags.length ? "<ul>" + flags.map((f) => `<li>${f}</li>`).join("") + "</ul>" : "<br>No common phishing indicators found."}
  `;
});
