// =====================================
// THREATLENS ANALYSIS — TESTS
// =====================================
//
// Dependency-free tests using the built-in Node.js test runner.
// Run from the frontend directory:  node --test
//
// Every test asserts the fail-safe contract: only an explicit,
// recognised verdict can ever produce "Safe".

const test = require("node:test");
const assert = require("node:assert/strict");

const analysis = require("../analysis.js");

const { VERDICT, STATE, FAILURE } = analysis;

const BASE_OPTIONS = {
    apiBaseUrl: "http://localhost:8000",
    analyzePath: "/api/v1/analyze",
    clientVersion: "0.1.0",
    timeoutMs: 15000
};

// Build a fake fetch Response-like object.
function response(payload, status) {
    const code = typeof status === "number" ? status : 200;
    return {
        ok: code >= 200 && code < 300,
        status: code,
        json: async function () {
            return payload;
        }
    };
}

// Build a fake fetch implementation that returns a fixed payload.
function fetchReturning(payload, status) {
    return async function () {
        return response(payload, status);
    };
}


// ---------------------------------------------------------------------
// 1-4. The four canonical verdicts
// ---------------------------------------------------------------------

test("1. explicit NO_THREAT_DETECTED maps to Safe", async () => {
    const result = await analysis.analyzeUrl("https://example.com", {
        ...BASE_OPTIONS,
        fetchImpl: fetchReturning({
            request_id: "abc",
            verdict: "NO_THREAT_DETECTED",
            score: 0.04,
            model_version: "rf-2026-12-01",
            reasons: []
        })
    });

    assert.equal(result.verdict, VERDICT.SAFE);
    assert.equal(result.state, STATE.SAFE);
    assert.equal(result.score, 0.04);
});

test("2. SUSPICIOUS maps to suspicious", async () => {
    const result = await analysis.analyzeUrl("https://example.com", {
        ...BASE_OPTIONS,
        fetchImpl: fetchReturning({
            verdict: "SUSPICIOUS",
            score: 0.82,
            reasons: [
                {
                    code: "IP_HOST",
                    label: "The link uses a raw IP address instead of a domain name."
                }
            ]
        })
    });

    assert.equal(result.verdict, VERDICT.SUSPICIOUS);
    assert.equal(result.state, STATE.SUSPICIOUS);
    assert.equal(result.score, 0.82);
    assert.equal(result.reasons.length, 1);
    assert.equal(result.reasons[0].code, "IP_HOST");
});

test("3. DANGEROUS maps to dangerous", async () => {
    const result = await analysis.analyzeUrl("https://example.com", {
        ...BASE_OPTIONS,
        fetchImpl: fetchReturning({
            verdict: "DANGEROUS",
            score: 0.97,
            reasons: []
        })
    });

    assert.equal(result.verdict, VERDICT.DANGEROUS);
    assert.equal(result.state, STATE.DANGEROUS);
});

test("4. explicit UNKNOWN maps to unknown and hides the score", async () => {
    const result = await analysis.analyzeUrl("https://example.com", {
        ...BASE_OPTIONS,
        fetchImpl: fetchReturning({
            verdict: "UNKNOWN",
            score: 0.5,
            reasons: [{ code: "X", label: "Should not be shown" }]
        })
    });

    assert.equal(result.verdict, VERDICT.UNKNOWN);
    assert.equal(result.state, STATE.UNKNOWN);
    assert.equal(result.score, null);
    assert.deepEqual(result.reasons, []);
});


// ---------------------------------------------------------------------
// 5-6. Missing / invalid verdicts
// ---------------------------------------------------------------------

test("5. missing verdict becomes UNKNOWN", async () => {
    const result = await analysis.analyzeUrl("https://example.com", {
        ...BASE_OPTIONS,
        fetchImpl: fetchReturning({ score: 0.1 })
    });

    assert.equal(result.state, STATE.UNKNOWN);
    assert.equal(result.score, null);
});

test("6. unrecognised verdict becomes UNKNOWN", async () => {
    const result = await analysis.analyzeUrl("https://example.com", {
        ...BASE_OPTIONS,
        fetchImpl: fetchReturning({ verdict: "TOTALLY_FINE", score: 0 })
    });

    assert.equal(result.state, STATE.UNKNOWN);
});

test('6b. the literal string "SAFE" is not a verdict and becomes UNKNOWN', async () => {
    const result = await analysis.analyzeUrl("https://example.com", {
        ...BASE_OPTIONS,
        fetchImpl: fetchReturning({ verdict: "SAFE", score: 0 })
    });

    assert.equal(result.state, STATE.UNKNOWN);
});


// ---------------------------------------------------------------------
// 7-10. Failure modes — all must be UNKNOWN, never Safe
// ---------------------------------------------------------------------

test("7. network failure becomes UNKNOWN", async () => {
    const result = await analysis.analyzeUrl("https://example.com", {
        ...BASE_OPTIONS,
        fetchImpl: async function () {
            throw new TypeError("Failed to fetch");
        }
    });

    assert.equal(result.state, STATE.UNKNOWN);
    assert.equal(result.failure, FAILURE.NETWORK);
    assert.equal(result.score, null);
});

test("8. timeout becomes UNKNOWN", async () => {
    const result = await analysis.analyzeUrl("https://example.com", {
        ...BASE_OPTIONS,
        timeoutMs: 20,
        fetchImpl: function (endpoint, options) {
            return new Promise(function (_resolve, reject) {
                options.signal.addEventListener("abort", function () {
                    const error = new Error("Aborted");
                    error.name = "AbortError";
                    reject(error);
                });
            });
        }
    });

    assert.equal(result.state, STATE.UNKNOWN);
    assert.equal(result.failure, FAILURE.TIMEOUT);
    assert.equal(result.score, null);
});

test("9. invalid JSON becomes UNKNOWN", async () => {
    const result = await analysis.analyzeUrl("https://example.com", {
        ...BASE_OPTIONS,
        fetchImpl: async function () {
            return {
                ok: true,
                status: 200,
                json: async function () {
                    throw new SyntaxError("Unexpected token < in JSON");
                }
            };
        }
    });

    assert.equal(result.state, STATE.UNKNOWN);
    assert.equal(result.failure, FAILURE.INVALID_JSON);
});

test("10. non-2xx response becomes UNKNOWN", async () => {
    const result = await analysis.analyzeUrl("https://example.com", {
        ...BASE_OPTIONS,
        fetchImpl: fetchReturning({ detail: "Internal Server Error" }, 500)
    });

    assert.equal(result.state, STATE.UNKNOWN);
    assert.equal(result.failure, FAILURE.SERVER);
});


// ---------------------------------------------------------------------
// Request contract
// ---------------------------------------------------------------------

test("sends a JSON POST with url and client_version to /api/v1/analyze", async () => {
    let captured = null;

    const result = await analysis.analyzeUrl("https://example.com", {
        ...BASE_OPTIONS,
        fetchImpl: async function (endpoint, options) {
            captured = { endpoint: endpoint, options: options };
            return response({ verdict: "NO_THREAT_DETECTED", score: 0, reasons: [] });
        }
    });

    assert.equal(captured.endpoint, "http://localhost:8000/api/v1/analyze");
    assert.equal(captured.options.method, "POST");
    assert.equal(captured.options.headers["Content-Type"], "application/json");
    assert.deepEqual(JSON.parse(captured.options.body), {
        url: "https://example.com",
        client_version: "0.1.0"
    });
    assert.equal(result.state, STATE.SAFE);
});


// ---------------------------------------------------------------------
// URL validation
// ---------------------------------------------------------------------

test("rejects URLs without a scheme and never adds one", () => {
    assert.equal(analysis.validateUrlInput("example.com").ok, false);
});

test("rejects non-http(s) protocols", () => {
    assert.equal(analysis.validateUrlInput("ftp://example.com").ok, false);
    assert.equal(analysis.validateUrlInput("javascript:alert(1)").ok, false);
});

test("rejects blank input", () => {
    assert.equal(analysis.validateUrlInput("").ok, false);
    assert.equal(analysis.validateUrlInput("   ").ok, false);
});

test("accepts http and https URLs", () => {
    assert.equal(analysis.validateUrlInput("https://example.com").ok, true);
    assert.equal(analysis.validateUrlInput("http://example.com/path?q=1").ok, true);
});

test("invalid input short-circuits before any network call", async () => {
    let called = false;

    const result = await analysis.analyzeUrl("example.com", {
        ...BASE_OPTIONS,
        fetchImpl: async function () {
            called = true;
            return response({}, 200);
        }
    });

    assert.equal(called, false);
    assert.equal(result.state, STATE.UNKNOWN);
    assert.equal(result.failure, FAILURE.INVALID_URL);
});


// ---------------------------------------------------------------------
// Field-level helpers
// ---------------------------------------------------------------------

test("only finite scores within 0..1 are accepted", () => {
    assert.equal(analysis.parseScore(0.5), 0.5);
    assert.equal(analysis.parseScore(2), null);
    assert.equal(analysis.parseScore(-1), null);
    assert.equal(analysis.parseScore(NaN), null);
    assert.equal(analysis.parseScore("0.5"), null);
    assert.equal(analysis.parseScore(undefined), null);
});

test("only well-formed reasons are kept", () => {
    const reasons = analysis.sanitizeReasons([
        { code: "A", label: "Alpha" },
        null,
        { code: "", label: "" },
        { code: "B" },
        "nope"
    ]);

    assert.equal(reasons.length, 2);
    assert.equal(reasons[0].code, "A");
    assert.equal(reasons[1].code, "B");
});
