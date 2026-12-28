# ThreatLens — Project Tasks & Execution Plan (v1.1)

**Event:** VYOM Edition 1 (2–3 January 2027) · **Team:** Code X  
**Scope:** Android-First Phishing Link Protection Checkpoint (Technical PRD v1.1)  
**Repository:** `github.com/samehapatel29-spec/ThreatLens`  
**Status Legend:** `[ ]` Not Started · `[~]` In Progress · `[x]` Done · `[-]` Deferred (Post-MVP)

---

## Phase 1: Project Setup, Repo Audit & Contract Freeze
**Goal:** Establish the Kotlin Android shell, audit the existing Python/FastAPI/ML repo, and freeze the API + explainability contract before parallel build.  
**Target Window:** 24–25 Dec 2026

| ID | Task | Owner | Priority | Deliverable | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| P1-01 | Audit existing `backend/`, `model/`, and feature-extraction scripts; confirm exact route, artifact path, and feature order | Shubham, Sameha | **P0** | Written backend/ML inventory note in `docs/` | `[ ]` |
| P1-02 | Initialize Android Kotlin project (`android/`) with Compose/SDK config and clean package layout | Ibrahim, Shubhangi | **P0** | Compilable Android shell in repo | `[ ]` |
| P1-03 | Freeze `POST /api/v1/analyze` JSON schema (`request_id`, `verdict`, `score`, `model_version`, `reasons[]`) | Shubham, Sameha | **P0** | Frozen API contract in `ARCHITECTURE.md` | `[ ]` |
| P1-04 | Define grounded **Feature-to-Reason Mapping Contract** (`IP_HOST`, `TYPOSQUATTING_BRAND`, `RECENT_DOMAIN_AGE`, `NO_HTTPS_SENSITIVE`) | Sameha | **P0** | Mapping table verified against actual extractor | `[ ]` |
| P1-05 | Confirm `README.md`, `RULES.md`, `ARCHITECTURE.md`, and `DESIGN.md` align to Android-first v1.1 | Sameha | **P1** | Consistent docs at repo root | `[x]` |

---

## Phase 2: Authentication, Consent & Trust Boundary
**Goal:** Align with v1.1 privacy-first scope—explicitly deferring user login/accounts while implementing Android consent (`ROLE_BROWSER`), zero-permission discipline, and API transport security.  
**Target Window:** 25–26 Dec 2026

| ID | Task | Owner | Priority | Deliverable | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| P2-01 | **User Accounts / Login / Cloud Auth:** Explicitly **excluded from MVP** per PRD Non-Goals (no Supabase/Firebase auth required for VYOM demo) | Team | **P2** | Deferred to post-hackathon roadmap | `[-]` |
| P2-02 | Implement Android `ROLE_BROWSER` consent request (`RoleManager` API 29+) and Settings guidance for pre-29 devices | Ibrahim | **P0** | System consent flow; denial leaves manual scan usable | `[ ]` |
| P2-03 | Audit `AndroidManifest.xml` to ensure **zero invasive permissions** (no SMS, notifications, contacts, or accessibility) | Ibrahim, Sameha | **P0** | Clean manifest review sign-off | `[ ]` |
| P2-04 | Enforce HTTPS-only API transport with standard TLS certificate validation and redacted logging (no raw URLs) | Shubham, Ibrahim | **P0** | Verified HTTPS config & redacted logs | `[ ]` |

---

## Phase 3: Android P0 Link-Interception Loop & Privacy Sanitizer
**Goal:** Prove the critical-path real-device flow: *external app/ADB → `ACTION_VIEW` → local sanitize → hold navigation → explicit browser handoff without a loop*.  
**Target Window:** 25–27 Dec 2026

| ID | Task | Owner | Priority | Deliverable | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| P3-01 | Register exported checkpoint Activity with separate `http` and `https` `ACTION_VIEW` (`DEFAULT`, `BROWSABLE`) intent filters | Ibrahim | **P0** | ADB launches ThreatLens for both schemes on 2 devices | `[ ]` |
| P3-02 | Implement local URL validator & **privacy parameter stripper** (reject malformed/`userinfo`/non-HTTP(S); cap `2,048` chars; strip `utm_*`, `fbclid`, `gclid`, `#fragments`) | Ibrahim | **P0** | Unit-tested Kotlin sanitizer module | `[ ]` |
| P3-03 | Implement explicit browser-package `ACTION_VIEW` handoff + `finish()` to prevent redirect loops | Ibrahim | **P0** | Loop-free Chrome/browser open verified on device | `[ ]` |
| P3-04 | Handle `onNewIntent`, repeated link taps, and no-browser-installed edge case cleanly | Ibrahim | **P0** | Lifecycle & edge-case test log | `[ ]` |
| P3-05 | **Critical-Path Decision Gate:** Validate real-device default-handler routing; confirm Share/Open-with fallback readiness | Team | **P0** | Go / Pivot note recorded | `[ ]` |

---

## Phase 4: Backend Inference API, ML Audit & Explainability
**Goal:** Harden FastAPI inference with zero SSRF risk, complete the mandatory ML leakage audit, and return grounded plain-language reasons.  
**Target Window:** 26–28 Dec 2026

| ID | Task | Owner | Priority | Deliverable | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| P4-01 | Enforce Pydantic server-side URL validation (`http`/`https`, `≤ 2,048` chars, reject `userinfo`) and **no outbound HTTP/DNS fetching** | Shubham | **P0** | Safe FastAPI endpoint + `pytest` suite | `[ ]` |
| P4-02 | Load ML model once at startup; fail readiness cleanly if artifact or feature metadata is missing | Shubham | **P0** | Readiness check & artifact version metadata | `[ ]` |
| P4-03 | Run mandatory ML leakage audit (deduplicate URLs before split, group-aware split by registrable domain, check preprocessing leakage) | Sameha | **P0** | Audited evaluation report (precision, recall, F1, FPR, ROC/PR-AUC) | `[ ]` |
| P4-04 | Test hard-negative legitimate URLs (Indian banking, UPI, gov, edu, e-commerce, short links) and tune verdict thresholds | Sameha | **P0** | Threshold & false-positive analysis table | `[ ]` |
| P4-05 | Wire feature-to-reason mapper so `reasons[]` only emits signals genuinely computed by `feature_extraction.py` | Shubham, Sameha | **P0** | Grounded JSON responses verified via fixtures | `[ ]` |

---

## Phase 5: Android UI, Fail-Safe `UNKNOWN` UX & Fallbacks
**Goal:** Build the calm, minimal UI defined in `DESIGN.md` with strict fail-safe handling and manual/QR fallback paths.  
**Target Window:** 27–30 Dec 2026

| ID | Task | Owner | Priority | Deliverable | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| P5-01 | Implement Onboarding, Checking (`2.5 s` timeout), and Verdict screens (`NO_THREAT_DETECTED`, `SUSPICIOUS`, `DANGEROUS`, `UNKNOWN`) | Shubhangi | **P0** | Styled Compose/UI screens matching `DESIGN.md` | `[ ]` |
| P5-02 | Wire Retrofit/API client with strict `2.5 s` timeout, typed DTOs, and strict error mapping to `UNKNOWN` | Shubham, Ibrahim | **P0** | End-to-end device inference + timeout handling | `[ ]` |
| P5-03 | Enforce fail-safe UX: *Back to safety* primary on warnings; `UNKNOWN` never auto-opens or shows green/safe | Shubhangi | **P0** | Verified offline/5xx/timeout/bad-JSON states | `[ ]` |
| P5-04 | Build Manual Scan / Paste URL screen (and Share-to-ThreatLens entry) reusing the exact same validation & API pipeline | Shubhangi, Ibrahim | **P1** | Working fallback scanner for WebView/Custom Tab apps | `[ ]` |
| P5-05 | Add on-device QR scanner (camera permission only on user action; route decoded URL through primary pipeline) | Shubhangi | **P1** | Working QR scan or formally deferred if P0 at risk | `[ ]` |
| P5-06 | Optional minimal local scan history (host + verdict only) with clear-history button | Shubhangi | **P1** | Local history screen (if time permits) | `[ ]` |

---

## Phase 6: QA, Privacy Verification & Demo Readiness
**Goal:** Verify every P0 requirement across physical devices, freeze the release candidate, and lock a deterministic VYOM demo.  
**Target Window:** 29 Dec 2026 – 1 Jan 2027

| ID | Task | Owner | Priority | Deliverable | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| P6-01 | Run URL validation & privacy-stripping matrix (`ftp`, `javascript:`, `userinfo`, oversized, `utm_*`, `fbclid`, `gclid`, `#fragment`) | Ibrahim, Shubham | **P0** | Passed unit/integration test log | `[ ]` |
| P6-02 | Run fail-safe fault injection (airplane mode, `>2.5 s` timeout, HTTP 500/503, malformed JSON, TLS error) | All | **P0** | All faults render `UNKNOWN`; zero auto-opens | `[ ]` |
| P6-03 | Build source-app compatibility matrix (2 physical devices: pass vs. WebView/Custom Tab bypass) | Ibrahim, Shubhangi | **P0** | Honest pass/bypass table in `docs/` | `[ ]` |
| P6-04 | Freeze release candidate APK, tag Git release, and verify zero P0 bugs & zero raw URL logs in Logcat/backend | Sameha | **P0** | Stable APK + backup APK + release tag | `[ ]` |
| P6-05 | Run two live rehearsals (clean link, suspicious link, explicit handoff, `UNKNOWN` fail-safe) + finalize 7-slide deck & backup video | All | **P0** | Verified demo script & Open Innovation disclosure | `[ ]` |

---

## Phase 7: Post-Hackathon Roadmap (Deferred)
| ID | Task | Priority | Status |
| :--- | :--- | :--- | :--- |
| P7-01 | Community phishing reporting with rate limits, abuse controls, & human moderation queue | **P2** | `[-]` |
| P7-02 | Controlled batch retraining & versioned model promotion with rollback | **P2** | `[-]` |
| P7-03 | User accounts, cloud history sync, & multilingual UI support | **P2** | `[-]` |