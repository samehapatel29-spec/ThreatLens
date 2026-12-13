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
// URL INPUT VALIDATION
// =====================================

const urlForm = document.getElementById("urlForm");
const urlInput = document.getElementById("urlInput");
const checkButton = document.getElementById("checkButton");
const resultArea = document.getElementById("resultArea");


urlForm.addEventListener("submit", function (event) {

    event.preventDefault();

    const enteredURL = urlInput.value.trim();

    resultArea.classList.add("visible");

    resultArea.textContent = "";


    // Validate URL format
    try {

        const parsedURL = new URL(enteredURL);

        if (
            parsedURL.protocol !== "http:" &&
            parsedURL.protocol !== "https:"
        ) {
            throw new Error("Unsupported URL protocol");
        }

    } catch (error) {

        resultArea.textContent =
            "Please enter a valid website URL beginning with http:// or https://.";

        resultArea.style.borderColor = "#E65353";

        resultArea.style.background = "rgba(230, 83, 83, 0.08)";

        return;

    }


    // Backend is not connected yet.
    // Do not generate fake ML predictions.

    checkButton.disabled = true;

    checkButton.innerHTML = `
        Checking...
    `;

    resultArea.style.borderColor = "rgba(244, 185, 66, 0.3)";

    resultArea.style.background = "rgba(244, 185, 66, 0.07)";

    resultArea.textContent =
        "URL format is valid. Threat analysis is not available yet because the detection backend has not been connected.";


    checkButton.disabled = false;

    checkButton.innerHTML = `
        Check URL
        <i data-lucide="arrow-right"></i>
    `;

    if (window.lucide) {
        lucide.createIcons();
    }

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