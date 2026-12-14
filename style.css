// Official Indian Domains Whitelist
const officialDomains = [
  "onlinesbi.sbi", "sbi.co.in", "hdfcbank.com", "icicibank.com",
  "axisbank.com", "kotak.com", "pnbindia.in", "bankofbaroda.in",
  "uidai.gov.in", "incometax.gov.in", "parivahan.gov.in",
  "epfindia.gov.in", "irctc.co.in", "npci.org.in", "cybercrime.gov.in",
  "paytm.com", "phonepe.com", "amazon.in", "flipkart.com"
];

// High-risk TLDs commonly used by scammers
const suspiciousTLDs = [".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".buzz", ".click", ".loan"];

// Phishing keywords targeting Indian users
const scamKeywords = [
  "kyc", "pan-update", "aadhaar", "refund", "lottery", "winner",
  "challan", "electricity-bill", "disconnect", "gift", "claim",
  "verify-account", "reward", "apk", "loan-approved", "customer-care"
];

// Impersonated Indian Brands
const targetBrands = [
  "sbi", "hdfc", "icici", "axis", "kotak", "pnb", "paytm",
  "phonepe", "gpay", "uidai", "aadhaar", "irctc", "epfo", "amazon", "flipkart", "challan"
];

function switchTab(tab) {
  document.querySelectorAll(".tab-btn").forEach(btn => btn.classList.remove("active"));
  document.querySelectorAll(".panel").forEach(panel => panel.classList.remove("active"));
  document.getElementById("resultBox").classList.add("hidden");

  if (tab === "url") {
    document.querySelectorAll(".tab-btn")[0].classList.add("active");
    document.getElementById("url-panel").classList.add("active");
  } else {
    document.querySelectorAll(".tab-btn")[1].classList.add("active");
    document.getElementById("upi-panel").classList.add("active");
  }
}

function testSample(url) {
  document.getElementById("urlInput").value = url;
  analyzeURL();
}

function testUpiSample(upi) {
  document.getElementById("upiInput").value = upi;
  analyzeUPI();
}

function analyzeURL() {
  let rawInput = document.getElementById("urlInput").value.trim();
  const resultBox = document.getElementById("resultBox");

  if (!rawInput) {
    alert("Please enter a link or domain first.");
    return;
  }

  if (!rawInput.startsWith("http://") && !rawInput.startsWith("https://")) {
    rawInput = "http://" + rawInput;
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(rawInput);
  } catch (e) {
    showResult("danger", "❌ Invalid URL Format", ["Yeh valid website link nahi lag raha hai. Is par click na karein."]);
    return;
  }

  const hostname = parsedUrl.hostname.toLowerCase();
  const fullUrl = rawInput.toLowerCase();
  let riskScore = 0;
  let findings = [];

  // 1. Check if Official Whitelisted Domain
  const isOfficial = officialDomains.some(domain => hostname === domain || hostname.endsWith("." + domain));
  if (isOfficial) {
    showResult(
      "safe",
      "✅ Verified Official Indian Domain",
      [
        `Domain (${hostname}) official Indian organization/bank se match karta hai.`,
        "Phir bhi browser address bar mein spelling aur HTTPS lock zaroor check karein."
      ]
    );
    return;
  }

  // 2. Check IP Address URL
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    riskScore += 50;
    findings.push("Website domain naam ki jagah direct IP address use kar rahi hai (Malware/APK risk).");
  }

  // 3. Check HTTP (No SSL)
  if (parsedUrl.protocol === "http:") {
    riskScore += 20;
    findings.push("Website secure nahi hai (HTTPS missing — data encrypted nahi hai).");
  }

  // 4. Check Brand Impersonation
  targetBrands.forEach(brand => {
    if (hostname.includes(brand)) {
      riskScore += 45;
      findings.push(`Brand Impersonation Alert: Link mein '${brand.toUpperCase()}' ka naam hai, par yeh official website nahi hai!`);
    }
  });

  // 5. Check Suspicious TLDs
  suspiciousTLDs.forEach(tld => {
    if (hostname.endsWith(tld)) {
      riskScore += 30;
      findings.push(`Suspicious Domain Extension (${tld}): Scammers aksar saste domains use karte hain.`);
    }
  });

  // 6. Check Scam Keywords
  scamKeywords.forEach(word => {
    if (fullUrl.includes(word)) {
      riskScore += 25;
      findings.push(`Phishing Keyword Detected: URL mein '${word}' shabd maujood hai.`);
    }
  });

  // 7. Check Direct APK download
  if (fullUrl.endsWith(".apk")) {
    riskScore += 60;
    findings.push("🚨 CRITICAL: Yeh link direct Android APK file download karwa raha hai — bank account hack ho sakta hai!");
  }

  // 8. Check URL Shorteners
  const shorteners = ["bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly"];
  if (shorteners.includes(hostname)) {
    riskScore += 25;
    findings.push("Shortened URL hai: Asli destination chhupaya gaya hai. Unknown sender se aaya ho toh open na karein.");
  }

  // Final Verdict
  if (riskScore >= 45) {
    showResult("danger", "🚨 HIGH RISK — Possible Scam / Phishing Link!", findings);
  } else if (riskScore >= 20) {
    showResult("warning", "⚠️ CAUTION — Suspicious Indicators Found", findings);
  } else {
    showResult(
      "safe",
      "🟢 No Obvious Phishing Patterns Detected",
      [
        `Domain: ${hostname}`,
        "Koi known scam keyword ya fake bank pattern nahi mila.",
        "Note: Nayi unknown websites par OTP, password ya card details kabhi na daalein."
      ]
    );
  }
}

function analyzeUPI() {
  const upi = document.getElementById("upiInput").value.trim().toLowerCase();
  if (!upi) {
    alert("Please enter a UPI ID.");
    return;
  }

  if (!upi.includes("@")) {
    showResult("danger", "❌ Invalid UPI ID Format", ["Valid UPI ID mein '@' hota hai (jaise name@okicici)."]);
    return;
  }

  const [prefix, handle] = upi.split("@");
  let findings = [];
  let riskScore = 0;

  const scamUpiWords = ["refund", "support", "customercare", "helpdesk", "prize", "lottery", "claim", "kyc", "cashback", "army", "olx"];
  scamUpiWords.forEach(word => {
    if (prefix.includes(word)) {
      riskScore += 50;
      findings.push(`Scam Pattern Alert: UPI ID mein '${word}' shabd hai. Koi bhi asli company refund dene ke liye UPI PIN nahi maangti!`);
    }
  });

  const validHandles = ["okicici", "okhdfcbank", "okaxis", "oksbi", "ybl", "ibl", "axl", "paytm", "ptyes", "apl", "upi"];
  if (!validHandles.includes(handle)) {
    riskScore += 20;
    findings.push(`Uncommon UPI Handle (@${handle}): Payment karne se pehle receiver ka naam verify karein.`);
  } else {
    findings.push(`Recognized Bank/App Handle (@${handle}).`);
  }

  if (riskScore >= 40) {
    showResult("danger", "🚨 HIGH RISK UPI ID — Do Not Enter UPI PIN!", findings);
  } else if (riskScore >= 20) {
    showResult("warning", "⚠️ Verify Receiver Name Before Paying", findings);
  } else {
    findings.push("Yaad rakhein: Paisa RECEIVE karne ke liye kabhi UPI PIN nahi daalna hota.");
    showResult("safe", "🟢 Standard UPI Format", findings);
  }
}

function showResult(type, title, items) {
  const resultBox = document.getElementById("resultBox");
  resultBox.className = `result-box ${type}`;
  resultBox.innerHTML = `
    <h3>${title}</h3>
    <ul>
      ${items.map(item => `<li>${item}</li>`).join("")}
    </ul>
  `;
  resultBox.classList.remove("hidden");
}
