// =====================================
// THREATLENS FRONTEND INTERACTIONS
// =====================================


// Initialize Lucide icons
if (window.lucide) {
    lucide.createIcons();
}


// =====================================
// MOBILE NAVIGATION
// =====================================

const menuToggle = document.getElementById("menuToggle");
const navLinks = document.getElementById("navLinks");

menuToggle.addEventListener("click", () => {

    const isOpen = navLinks.classList.toggle("show");

    menuToggle.setAttribute("aria-expanded", isOpen);

    menuToggle.innerHTML = isOpen
        ? '<i data-lucide="x"></i>'
        : '<i data-lucide="menu"></i>';

    if (window.lucide) {
        lucide.createIcons();
    }

});


document.querySelectorAll(".nav-links a").forEach(link => {

    link.addEventListener("click", () => {

        navLinks.classList.remove("show");

        menuToggle.setAttribute("aria-expanded", "false");

        menuToggle.innerHTML = '<i data-lucide="menu"></i>';

        if (window.lucide) {
            lucide.createIcons();
        }

    });

});


// =====================================
// URL ANALYSIS (API INTEGRATION)
// =====================================

const urlForm = document.getElementById("urlForm");
const urlInput = document.getElementById("urlInput");
const checkButton = document.getElementById("checkButton");
const resultArea = document.getElementById("resultArea");

// Pure logic lives in analysis.js; environment settings live in config.js.
const analysis = window.ThreatLensAnalysis;
const config = window.THREATLENS_CONFIG || {};


// Visual identity for each verdict state. This mapping is fail-safe:
// anything that is not an explicit, recognised verdict becomes "unknown".
const RESULT_STATES = {

    safe: {
        title: "Safe",
        icon: "shield-check",
        description: "No threat was detected for this URL."
    },

    suspicious: {
        title: "Suspicious",
        icon: "alert-triangle",
        description: "This URL was flagged as suspicious. Proceed with caution."
    },

    dangerous: {
        title: "Dangerous",
        icon: "shield-alert",
        description: "This URL was classified as dangerous. Do not open it."
    },

    unknown: {
        title: "Unable to Verify",
        icon: "help-circle",
        description: "ThreatLens could not verify this URL right now."
    }

};

const DEFAULT_BUTTON_HTML = `
    Check URL
    <i data-lucide="arrow-right"></i>
`;

let isAnalyzing = false;


function setButtonLoading(loading) {

    checkButton.disabled = loading;

    checkButton.innerHTML = loading ? "Checking..." : DEFAULT_BUTTON_HTML;

    if (!loading && window.lucide) {
        lucide.createIcons();
    }

}


function resetResultArea() {

    resultArea.className = "result-area";

    resultArea.style.borderColor = "";

    resultArea.style.background = "";

    resultArea.textContent = "";

}


function showLoading(message) {

    resetResultArea();

    resultArea.classList.add("visible");

    resultArea.innerHTML = `
        <div class="result-loading">
            <span class="result-spinner" aria-hidden="true"></span>
            ${message}
        </div>
    `;

}


function renderResult(result) {

    resetResultArea();

    const state = RESULT_STATES[result.state] || RESULT_STATES.unknown;

    resultArea.classList.add("visible", "result-" + result.state);


    const headline = document.createElement("div");
    headline.className = "result-headline";

    const icon = document.createElement("i");
    icon.setAttribute("data-lucide", state.icon);
    headline.appendChild(icon);

    const title = document.createElement("span");
    title.className = "result-title";
    title.textContent = state.title;
    headline.appendChild(title);

    resultArea.appendChild(headline);


    // The description explains an UNKNOWN state using the real reason;
    // otherwise it states the verdict category. No threat explanation is invented.
    const description = document.createElement("p");
    description.className = "result-description";
    description.textContent = (result.state === "unknown" && result.message)
        ? result.message
        : state.description;
    resultArea.appendChild(description);


    // The risk score is only shown for a verified verdict that returned one.
    if (result.state !== "unknown" && typeof result.score === "number") {

        const scoreLine = document.createElement("div");
        scoreLine.className = "result-score";

        const scoreLabel = document.createElement("span");
        scoreLabel.textContent = "Risk score";

        const scoreValue = document.createElement("strong");
        scoreValue.textContent = Math.round(result.score * 100) + "%";

        scoreLine.appendChild(scoreLabel);
        scoreLine.appendChild(scoreValue);
        resultArea.appendChild(scoreLine);

    }


    // Only reasons actually returned by the API are displayed.
    if (Array.isArray(result.reasons) && result.reasons.length > 0) {

        const list = document.createElement("ul");
        list.className = "result-reasons";

        result.reasons.forEach(function (reason) {

            const item = document.createElement("li");

            if (reason.code) {
                const code = document.createElement("span");
                code.className = "reason-code";
                code.textContent = reason.code;
                item.appendChild(code);
            }

            const label = document.createElement("span");
            label.className = "reason-label";
            label.textContent = reason.label || reason.code;
            item.appendChild(label);

            list.appendChild(item);

        });

        resultArea.appendChild(list);

    }

    if (window.lucide) {
        lucide.createIcons();
    }

}


urlForm.addEventListener("submit", async function (event) {

    event.preventDefault();

    // Prevent duplicate submissions while a request is running.
    if (isAnalyzing) {
        return;
    }

    const enteredURL = urlInput.value.trim();

    if (!analysis) {

        resetResultArea();

        resultArea.classList.add("visible", "result-unknown");

        resultArea.textContent =
            "ThreatLens analysis is unavailable in this browser.";

        return;

    }

    const validation = analysis.validateUrlInput(enteredURL);

    if (!validation.ok) {

        resetResultArea();

        resultArea.classList.add("visible", "result-unknown");

        resultArea.textContent = validation.message;

        return;

    }


    isAnalyzing = true;
    setButtonLoading(true);
    showLoading("Analyzing this URL...");

    let result;

    try {

        result = await analysis.analyzeUrl(enteredURL, {
            apiBaseUrl: config.apiBaseUrl,
            analyzePath: config.analyzePath,
            clientVersion: config.clientVersion,
            timeoutMs: config.requestTimeoutMs,
            fetchImpl: (typeof fetch === "function") ? fetch.bind(window) : null
        });

    } catch (error) {

        // analyzeUrl is fail-safe; this guards against unexpected throws.
        result = {
            state: "unknown",
            score: null,
            reasons: [],
            message: "ThreatLens could not verify this URL. Please try again."
        };

    } finally {

        isAnalyzing = false;
        setButtonLoading(false);

    }

    renderResult(result);

});


// =====================================
// SCROLL REVEAL ANIMATION
// =====================================

const revealElements = document.querySelectorAll(
    ".step-card, .result-card, .about-content"
);

const observer = new IntersectionObserver((entries) => {

    entries.forEach(entry => {

        if (entry.isIntersecting) {

            entry.target.classList.add("revealed");

            observer.unobserve(entry.target);

        }

    });

}, {
    threshold: 0.12
});


revealElements.forEach(element => {

    element.classList.add("reveal");

    observer.observe(element);

});


// =====================================
// ACTIVE NAVIGATION
// =====================================

const sections = document.querySelectorAll(
    "main section[id]"
);

const navigationLinks = document.querySelectorAll(
    ".nav-links a"
);

window.addEventListener("scroll", () => {

    let currentSection = "";

    sections.forEach(section => {

        const sectionTop = section.offsetTop - 120;

        if (window.scrollY >= sectionTop) {
            currentSection = section.getAttribute("id");
        }

    });

    navigationLinks.forEach(link => {

        link.classList.toggle(
            "active",
            link.getAttribute("href") === "#" + currentSection
        );

    });

});