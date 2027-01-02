// =====================================
// THREATLENS ANALYSIS LOGIC
// =====================================
//
// Pure, dependency-free logic shared by the UI (script.js) and the
// Node test suite (tests/analysis.test.js). This file must not touch
// the DOM so that it stays testable with `node --test`.
//
// Safety contract: any missing, malformed, unrecognised or failed
// result resolves to UNKNOWN ("Unable to Verify") and is NEVER SAFE.

(function (root, factory) {
    const api = factory();

    if (typeof module === "object" && module.exports) {
        module.exports = api;
    } else {
        root.ThreatLensAnalysis = api;
    }
})(typeof self !== "undefined" ? self : this, function () {
    "use strict";

    // Canonical backend verdicts (exact API contract values).
    const VERDICT = {
        SAFE: "NO_THREAT_DETECTED",
        SUSPICIOUS: "SUSPICIOUS",
        DANGEROUS: "DANGEROUS",
        UNKNOWN: "UNKNOWN"
    };

    // UI states used for styling and announcements.
    const STATE = {
        SAFE: "safe",
        SUSPICIOUS: "suspicious",
        DANGEROUS: "dangerous",
        UNKNOWN: "unknown"
    };

    // Why an analysis could not be verified. All map to UNKNOWN.
    const FAILURE = {
        INVALID_URL: "invalid_url",
        TIMEOUT: "timeout",
        NETWORK: "network",
        SERVER: "server",
        INVALID_JSON: "invalid_json"
    };

    /**
     * Normalise any raw verdict value to one of the four canonical
     * verdicts. Anything missing, malformed or unrecognised becomes
     * UNKNOWN. This function never returns a "safe" value by default.
     */
    function normalizeVerdict(raw) {
        if (typeof raw !== "string") {
            return VERDICT.UNKNOWN;
        }

        switch (raw.trim().toUpperCase()) {
            case "NO_THREAT_DETECTED":
                return VERDICT.SAFE;
            case "SUSPICIOUS":
                return VERDICT.SUSPICIOUS;
            case "DANGEROUS":
                return VERDICT.DANGEROUS;
            default:
                return VERDICT.UNKNOWN;
        }
    }

    /** Map a canonical verdict to a UI state. */
    function mapVerdictToState(verdict) {
        switch (normalizeVerdict(verdict)) {
            case VERDICT.SAFE:
                return STATE.SAFE;
            case VERDICT.SUSPICIOUS:
                return STATE.SUSPICIOUS;
            case VERDICT.DANGEROUS:
                return STATE.DANGEROUS;
            default:
                return STATE.UNKNOWN;
        }
    }

    /**
     * Validate user input. Accepts only well-formed absolute HTTP/HTTPS
     * URLs. The scheme is never added automatically, and the URL is
     * never fetched from the frontend.
     */
    function validateUrlInput(raw) {
        if (typeof raw !== "string" || raw.trim() === "") {
            return { ok: false, message: "Please enter a website URL." };
        }

        const value = raw.trim();

        // Reject whitespace and control characters anywhere in the URL.
        if (/[\s\u0000-\u001F\u007F]/.test(value)) {
            return {
                ok: false,
                message: "The URL must not contain spaces or control characters."
            };
        }

        let parsed;
        try {
            // Requires an explicit scheme; does not prepend one.
            parsed = new URL(value);
        } catch (error) {
            return {
                ok: false,
                message: "Please enter a valid URL beginning with http:// or https://."
            };
        }

        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
            return {
                ok: false,
                message: "Only http:// and https:// URLs are supported."
            };
        }

        if (!parsed.hostname) {
            return { ok: false, message: "Please enter a URL with a valid hostname." };
        }

        return { ok: true, url: value };
    }

    /** Accept a risk score only when it is a finite number within 0..1. */
    function parseScore(raw) {
        if (typeof raw !== "number" || !Number.isFinite(raw)) {
            return null;
        }
        if (raw < 0 || raw > 1) {
            return null;
        }
        return raw;
    }

    /** Keep only well-formed reasons actually returned by the API. */
    function sanitizeReasons(raw) {
        if (!Array.isArray(raw)) {
            return [];
        }

        const reasons = [];
        raw.forEach(function (entry) {
            if (!entry || typeof entry !== "object") {
                return;
            }
            const code = typeof entry.code === "string" ? entry.code.trim() : "";
            const label = typeof entry.label === "string" ? entry.label.trim() : "";
            if (code === "" && label === "") {
                return;
            }
            reasons.push({ code: code, label: label });
        });
        return reasons;
    }

    /** Join a base URL and a path into a single endpoint string. */
    function buildEndpoint(baseUrl, path) {
        const base = (typeof baseUrl === "string" && baseUrl !== "")
            ? baseUrl.replace(/\/+$/, "")
            : "";
        const suffix = (typeof path === "string" && path !== "")
            ? (path.charAt(0) === "/" ? path : "/" + path)
            : "/api/v1/analyze";
        return base + suffix;
    }

    /** Build a fail-safe UNKNOWN result. */
    function unknownResult(failure, message) {
        return {
            verdict: VERDICT.UNKNOWN,
            state: STATE.UNKNOWN,
            score: null,
            modelVersion: null,
            reasons: [],
            requestId: null,
            failure: failure || null,
            message: message || null
        };
    }

    /** Build a result for a valid 2xx payload. */
    function parsedResult(payload) {
        const verdict = normalizeVerdict(payload.verdict);
        const isUnknown = verdict === VERDICT.UNKNOWN;

        return {
            verdict: verdict,
            state: mapVerdictToState(verdict),
            // A risk score is only meaningful for a confirmed verdict.
            score: isUnknown ? null : parseScore(payload.score),
            modelVersion: typeof payload.model_version === "string" ? payload.model_version : null,
            // Never invent explanations; only show API-provided reasons.
            reasons: isUnknown ? [] : sanitizeReasons(payload.reasons),
            requestId: typeof payload.request_id === "string" ? payload.request_id : null,
            failure: null,
            message: null
        };
    }

    /**
     * Call the ThreatLens analysis API and return an always-safe result.
     *
     * Every failure mode (invalid input, timeout, network error, non-2xx
     * response, unreadable JSON) resolves to UNKNOWN — never SAFE.
     *
     * @param {string} rawUrl  user-entered URL
     * @param {object} options { apiBaseUrl, analyzePath, clientVersion,
     *                           timeoutMs, fetchImpl }
     * @returns {Promise<object>} normalized result
     */
    async function analyzeUrl(rawUrl, options) {
        const opts = options || {};

        const validation = validateUrlInput(rawUrl);
        if (!validation.ok) {
            return unknownResult(FAILURE.INVALID_URL, validation.message);
        }

        const fetchImpl = opts.fetchImpl;
        if (typeof fetchImpl !== "function") {
            return unknownResult(
                FAILURE.NETWORK,
                "ThreatLens could not reach the analysis service. Please try again."
            );
        }

        const endpoint = buildEndpoint(opts.apiBaseUrl, opts.analyzePath);
        const timeoutMs = (typeof opts.timeoutMs === "number" && opts.timeoutMs > 0)
            ? opts.timeoutMs
            : 15000;

        const controller = (typeof AbortController === "function")
            ? new AbortController()
            : null;
        let timer = null;
        if (controller) {
            timer = setTimeout(function () { controller.abort(); }, timeoutMs);
        }

        let response;
        try {
            response = await fetchImpl(endpoint, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    url: validation.url,
                    client_version: opts.clientVersion
                }),
                signal: controller ? controller.signal : undefined
            });
        } catch (error) {
            if (timer !== null) {
                clearTimeout(timer);
            }
            if (error && error.name === "AbortError") {
                return unknownResult(
                    FAILURE.TIMEOUT,
                    "The analysis request timed out. Please try again."
                );
            }
            return unknownResult(
                FAILURE.NETWORK,
                "ThreatLens could not reach the analysis service. Check your connection and try again."
            );
        }

        if (timer !== null) {
            clearTimeout(timer);
        }

        if (!response || typeof response.ok !== "boolean") {
            return unknownResult(
                FAILURE.NETWORK,
                "ThreatLens could not read the analysis service response."
            );
        }

        if (!response.ok) {
            return unknownResult(
                FAILURE.SERVER,
                "The analysis service returned an error (status " + response.status + "). Please try again later."
            );
        }

        let payload;
        try {
            payload = await response.json();
        } catch (error) {
            return unknownResult(
                FAILURE.INVALID_JSON,
                "The analysis service returned an unreadable response."
            );
        }

        if (!payload || typeof payload !== "object") {
            return unknownResult(
                FAILURE.INVALID_JSON,
                "The analysis service returned an unreadable response."
            );
        }

        return parsedResult(payload);
    }

    return {
        VERDICT: VERDICT,
        STATE: STATE,
        FAILURE: FAILURE,
        normalizeVerdict: normalizeVerdict,
        mapVerdictToState: mapVerdictToState,
        validateUrlInput: validateUrlInput,
        parseScore: parseScore,
        sanitizeReasons: sanitizeReasons,
        buildEndpoint: buildEndpoint,
        analyzeUrl: analyzeUrl
    };
});
