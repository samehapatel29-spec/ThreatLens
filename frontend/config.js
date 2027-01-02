// =====================================
// THREATLENS FRONTEND CONFIGURATION
// =====================================
//
// Environment-specific settings live here, kept separate from the
// application logic in script.js. Nothing secret belongs in this file.
//
// To point the frontend at a deployed backend, either edit `apiBaseUrl`
// below or define `window.THREATLENS_API_BASE_URL` before this script
// loads. The development default targets a local FastAPI server.

const THREATLENS_CONFIG = {

    // Development default. Must include the scheme (http:// or https://).
    apiBaseUrl: (typeof window !== "undefined" && window.THREATLENS_API_BASE_URL)
        ? window.THREATLENS_API_BASE_URL
        : "http://localhost:8000",

    // ThreatLens analysis endpoint path.
    analyzePath: "/api/v1/analyze",

    // Sent as `client_version` in the request body.
    clientVersion: "0.1.0",

    // Abort a request that takes longer than this (milliseconds).
    requestTimeoutMs: 15000
};

if (typeof window !== "undefined") {
    window.THREATLENS_CONFIG = THREATLENS_CONFIG;
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = THREATLENS_CONFIG;
}
