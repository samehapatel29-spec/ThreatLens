# ThreatLens — Project Rules & AI/Human Collaboration Guide

**Version:** 1.1 · **Scope:** Android-First Link-Protection Checkpoint (VYOM Edition 1 · Team Code X)  
**Purpose:** Single source of truth for human developers and AI coding assistants contributing to `ThreatLens`.

---

## 1. General Principles

1. **Android-First Checkpoint Scope:** ThreatLens is a pre-navigation link-inspection checkpoint (`ACTION_VIEW` / `ROLE_BROWSER` + `Share URL` / manual paste fallback), **not** a web browser, VPN, or message-reading app. Do not introduce Chrome-extension-only assumptions or invasive permissions (`SMS`, notifications, accessibility) into core flows.
2. **Privacy by Construction:** Strip tracking query parameters (`utm_*`, `fbclid`, `gclid`, etc.) and `#fragments` locally on Android **before** calling the backend. Never log raw URLs, tokens, or request bodies in client, proxy, or server logs.
3. **Zero Destination Probing (No SSRF):** The backend must analyze only the sanitized URL string and deterministic lexical/structural features. Never issue outbound `HTTP` `GET`/`HEAD`, DNS lookups, redirects, or screenshots against user-submitted URLs.
4. **Fail-Safe Over Fail-Open (`UNKNOWN` Contract):** Network timeouts (`>2.5 s`), offline states, HTTP `5xx`, invalid JSON, TLS errors, or missing model artifacts **must** resolve to `UNKNOWN` (*"Unable to verify"*). Never silently fall back to `NO_THREAT_DETECTED` or auto-open a browser.
5. **Grounded Explainability & Honest Claims:** Every user-facing reason string must map strictly to a verified feature actually extracted by the backend (never fabricated). Never claim "100% accuracy," "blocks every phishing link," or "works in every app."
6. **AI/Human Collaboration Discipline:**
   * **Verify Before Claiming:** Never claim tests pass, metrics are reproduced, or a code audit is complete unless actually executed in the current session.
   * **Small, Reviewable Changes:** Prefer minimal, focused diffs aligned with P0 milestones over broad speculative refactors.
   * **Respect Frozen Contracts:** Do not alter the API JSON schema, verdict enum (`NO_THREAT_DETECTED`, `SUSPICIOUS`, `DANGEROUS`, `UNKNOWN`), or feature ordering without updating both client/backend and `docs/`.

---

## 2. Technology & Coding Standards

### A. Android Client (`android/` — Kotlin / Android SDK)
* **Intent & Lifecycle Hygiene:** Validate incoming `http`/`https` schemes, enforce max URL length (`2,048` chars), strip tracking params locally, and perform explicit browser-package handoff followed by `finish()` so ThreatLens never enters a redirect loop.
* **Resilient Networking:** Use typed DTOs, HTTPS-only endpoints, a strict `2.5 s` timeout, and strict JSON parsing that maps any failure to `UNKNOWN`.
* **UI & UX States:** Keep *No threat detected*, *Suspicious / Dangerous*, and *Unable to verify* visually and semantically distinct. Make *Back to safety* the primary action on warning states; hold navigation until explicit user action.

### B. Backend & API (`backend/` — Python / FastAPI / Uvicorn / Pydantic)
* **Strict Input Validation:** Re-validate schemes (`http`/`https`), length (`≤ 2,048` chars), and authority sanity (reject `userinfo` tricks) on the server using Pydantic schemas.
* **Deterministic Startup:** Load the serialized ML model once at startup; fail readiness checks cleanly if model artifacts or feature metadata are missing.
* **Error Handling:** Return explicit, schema-valid error responses—never leak stack traces or raw URLs in HTTP responses or logs.

### C. Machine Learning & Evaluation (`model/`, `backend/train_model.py`, `predict.py`)
* **No Data Leakage:** Deduplicate exact/near-duplicate URLs **before** train/test splitting; use group-aware splits by registrable domain where possible; fit preprocessing strictly on training data only.
* **Feature Parity:** Inference (`backend/feature_extraction.py`) and training (`backend/train_model.py`) must share identical feature definitions and column order, recorded in `model/metadata.json`.
* **Evaluation Rigor:** Do not treat historical proposal metrics as verified until reproduced on an audited split. Always report confusion matrix, precision, recall, F1, false-positive rate (FPR), and hard-negative checks (e.g., legitimate banking, UPI, gov, edu URLs).
* **Reproducibility:** Pin dependencies in `requirements.txt`, fix random seeds, and version every model artifact (`.joblib`/`.pkl`) alongside its metadata.

### D. Git, Testing & Definition of Done
* **Secrets & Artifacts:** Never commit `.env` files, API keys, raw user URLs, or unredacted debug logs.
* **PR / Task Done Criteria:** A change is complete only when unit/integration tests pass, manual acceptance checks are recorded, known limitations are noted, and the working P0 flow remains unbroken.

---

## 3. Project Structure

Keep all new code within the canonical v1.1 layout:

```text
ThreatLens/
├── README.md                     # Aligned v1.1 overview, run steps, & honest scope/limits
├── RULES.md                      # This AI/human collaboration ruleset
├── .gitignore
│
├── android/                      # [v1.1 Primary] Android link-checkpoint client (Kotlin)
│   └── app/src/main/
│       ├── AndroidManifest.xml   # ACTION_VIEW filters; no invasive permissions
│       ├── java/                 # Intent router, validator/stripper, API client, verdict UI, handoff
│       └── res/                  # Layouts, strings, themes, plain-language warning copy
│
├── backend/                      # Python / FastAPI inference & explainability service
│   ├── main.py                   # FastAPI app, routes, Pydantic schemas, redacted logging
│   ├── feature_extraction.py     # Deterministic URL feature parser (no destination probing)
│   ├── predict.py                # Model loader, verdict thresholds, feature-to-reason mapper
│   ├── train_model.py            # Reproducible training pipeline & leakage-checked splits
│   ├── requirements.txt          # Pinned backend & ML dependencies
│   └── tests/                    # Unit/integration tests (validation, features, UNKNOWN states)
│
├── model/                        # Versioned model artifacts & evaluation records
│   ├── *.joblib                  # Serialized classifier pipeline (or .pkl)
│   ├── metadata.json             # Feature names/order, model version, thresholds, eval summary
│   └── notebooks/                # EDA, experiments, & false-positive/error analysis
│
├── docs/                         # PRDs, architecture spec, evaluation & demo checklists
├── web/                          # Lightweight web UI / manual checker (secondary)
└── extension/                    # Chrome Manifest V3 extension (legacy/secondary)
```