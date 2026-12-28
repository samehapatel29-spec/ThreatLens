# ThreatLens — System Architecture Document (v1.1)

**Status:** Android-First Checkpoint Architecture (Supersedes Chrome-Extension-Led Proposal)  
**Context:** VYOM Edition 1 · Team Code X · Grounded in ThreatLens Technical PRD v1.1 (25 Dec 2026)  
**Repository:** `github.com/samehapatel29-spec/ThreatLens`  
**Note:** No direct repository code audit was performed in this session; existing paths reflect documented structure.

---

## 1. High-Level Architecture & Product Flow

ThreatLens acts as a **pre-navigation link-inspection checkpoint** on Android rather than a web browser or screen-scraping service. It does not render web pages, read SMS/notifications/private messages, or make server-side network requests to untrusted target URLs.

### Architectural Zones & Boundaries
* **Android Client Zone (Checkpoint App):** Receives external `HTTP`/`HTTPS` `ACTION_VIEW` intents (when configured as handler / `ROLE_BROWSER` with user consent), handles `Share` / manual paste fallbacks, validates and strips tracking query parameters (`utm_*`, `fbclid`, `gclid`) and `#fragments` locally, optionally decodes QR payloads locally, renders the verdict UI, and performs loop-free handoff to an installed browser.
* **Inference Backend Zone (FastAPI + ML Pipeline):** Exposes a fixed HTTPS inspection endpoint (`POST /api/v1/analyze`), re-validates the sanitized URL payload, extracts lexical/structural URL features locally without fetching or resolving the target host, runs trained ML inference, and maps active signals to grounded plain-language reasons.
* **Fail-Safe & Fallback Zone:** Any network timeout (`>2.5 s`), non-2xx/malformed response, offline state, or unsupported in-app WebView/Custom Tab bypass is handled explicitly—either surfacing `UNKNOWN` (*Unable to verify*) without failing open, or using `Share URL` / manual paste as a fallback scanner.

### End-to-End Product Flowchart

```text
+-------------------------------------------------------------------------+
| 1. SOURCE APP (WhatsApp, Gmail, SMS/Chat, or ADB Intent)                |
|    User taps an http/https link (or shares URL / pastes manually)       |
+------------------------------------+------------------------------------+
                                     |
                      +--------------+--------------+
                      | Intercepted via ACTION_VIEW |
                      | (if ThreatLens selected as  |
                      | handler / ROLE_BROWSER)?    |
                      +--------------+--------------+
                                     |
                 +-------------------+-------------------+
                 | YES                                   | NO (WebView / Custom Tab
                 v                                       | / non-default handler)
+-----------------------------------------+              v
| 2. ANDROID CLIENT: LOCAL VALIDATION &   |   +-----------------------------+
|    PRIVACY SANITIZATION                 |   | FALLBACK PATH               |
|  - Reject invalid/non-HTTP(S) schemes   |   | User taps "Share" ->        |
|  - Enforce length/authority sanity      |   | ThreatLens or pastes URL    |
|  - Strip utm_*, fbclid, gclid, #frag    |   | manually into scanner       |
|  - (Optional) Decode QR locally -> URL  |   +--------------+--------------+
+--------------------+--------------------+                  |
                     | <-------------------------------------+
                     v
+-----------------------------------------+
| 3. ANDROID UI: CHECKING STATE           |
|    Hold navigation; show "Checking..."  |
+--------------------+--------------------+
                     | HTTPS POST (sanitized URL only; 2.5 s timeout)
                     v
+-----------------------------------------+
| 4. FASTAPI BACKEND: FEATURE EXTRACTION  |
|  - Schema & URL validation              |
|  - Extract structural URL features      |
|  - NO outbound HTTP/HEAD/DNS to target  |
|    (SSRF & timing/leakage protection)   |
+--------------------+--------------------+
                     |
                     v
+-----------------------------------------+
| 5. ML MODEL & EXPLAINABILITY MAPPER     |
|  - Run trained classifier (.joblib/.pkl)|
|  - Map triggered features to grounded   |
|    plain-language reasons               |
|  - Return verdict + reasons JSON        |
+--------------------+--------------------+
                     |
         +-----------+-----------+
         | API reachable & valid | Timeout (>2.5s) / 5xx / Bad JSON / Offline
         v                       v
+------------------------+  +---------------------------------------------+
| 6a. VERDICT UI         |  | 6b. FAIL-SAFE UI: UNKNOWN ("Unable to verify")|
| - NO_THREAT_DETECTED   |  | - Never auto-open or mark safe              |
| - SUSPICIOUS           |  | - Offer Retry check, Back to safety, or     |
| - DANGEROUS            |  |   explicit user-confirmed browser open      |
| + Grounded reasons     |  +----------------------+----------------------+
+-----------+------------+                           |
            |                                        |
    +-------+-------+                                |
    | User choice   |                                |
    v               v                                v
[Back to safety]  [Continue to browser] <------------+
(Finish activity;  Explicit ACTION_VIEW targeting chosen browser package
 return to source) (e.g., Chrome) + finish() checkpoint so no loop occurs
```

### Core Security & Reliability Invariants
* **Client-Side Validation & Privacy Stripping:** Strips tracking query parameters (`utm_*`, `fbclid`, `gclid`) and fragments on-device before network transmission; rejects non-`HTTP`/`HTTPS` or malformed URLs early.
* **Zero Destination Probing (SSRF Safeguard):** Backend analyzes URL strings/features without issuing outbound `HTTP` `GET`/`HEAD` or live DNS lookups against the candidate URL.
* **Fail-Safe Verdict (`UNKNOWN`):** Errors, timeouts (`>2.5 s`), HTTP 5xx, TLS failures, and offline states map to *Unable to verify* rather than silently passing traffic through.
* **Loop-Free Browser Handoff:** Outgoing browser intents explicitly specify the target browser package and close the ThreatLens checkpoint activity via `finish()`.

---

## 2. Tech Stack

| Layer | Technologies & Components | Role in ThreatLens |
| :--- | :--- | :--- |
| **Mobile Client (Primary v1.1)** | Android (Kotlin / Android SDK), `ACTION_VIEW` intent filters, `ROLE_BROWSER` request flow, local QR scanner | Intercepts external links, performs local URL validation & query/fragment stripping, renders 3-state/unknown verdicts, executes explicit browser handoff. |
| **API & Backend Service** | Python, FastAPI, Uvicorn, Pydantic schemas | Validates sanitized requests, orchestrates feature extraction and model inference, returns structured verdict + grounded explanation payloads. |
| **Machine Learning & Explainability** | Scikit-learn, Pandas, Joblib (`.joblib`/`.pkl` artifacts), feature-to-reason mapping layer | Extracts lexical/structural URL signals (length, dots/hyphens/digits, subdomains, HTTPS/IP host, suspicious tokens/lookalikes) and maps active features to human-readable reasons. |
| **Legacy / Secondary Surfaces** | Chrome Extension (Manifest V3, JS), Web UI (`index.html`, `style.css`, `script.js`), Supabase / Firebase (planned) | Retained from earlier repo iterations for reference, manual/web testing, or future roadmap reuse—secondary to the Android checkpoint in v1.1. |
| **Tooling & Quality** | Git & GitHub, VS Code / Android Studio, Python/Android test suites | Version control, evaluation notebooks/scripts, latency/FPR benchmarking, and live device/ADB demo verification. |

---

## 3. Folder Structure

```text
ThreatLens/
├── README.md                          # Aligned v1.1 overview, run steps, & honest scope/limits
├── RULES.md                           # AI & human collaboration ruleset
├── ARCHITECTURE.md                    # This system architecture specification
├── .gitignore
│
├── android/                           # [v1.1 Primary] Android link-checkpoint client
│   ├── app/
│   │   └── src/
│   │       └── main/
│   │           ├── AndroidManifest.xml # ACTION_VIEW filters, launcher/share intents, no invasive perms
│   │           ├── java/               # Intent router, URL validator & param stripper, API client,
│   │           │                       # verdict UI, explicit browser handoff, optional QR scanner
│   │           └── res/                # Layouts, strings, themes, & plain-language warning copy
│   └── build.gradle.kts
│
├── backend/                           # Python / FastAPI inference & explainability service
│   ├── main.py                        # FastAPI app, routes, request/response schemas, CORS, logging
│   ├── feature_extraction.py          # Deterministic URL feature parser (no destination probing)
│   ├── predict.py                     # Model loader, threshold/verdict logic, feature-to-reason mapper
│   ├── train_model.py                 # Training pipeline, split & leakage checks, metric reporting
│   ├── requirements.txt               # Backend & ML dependencies (or pyproject.toml)
│   └── tests/                         # Unit/integration tests for validation, features, & API errors
│
├── model/                             # Trained model artifacts & evaluation assets
│   ├── *.joblib                       # Serialized classifier pipeline (or .pkl)
│   ├── metadata.json                  # Feature names/order, model version, thresholds, eval notes
│   └── notebooks/                     # EDA, feature experiments, & error/false-positive analysis
│
├── docs/                              # PRDs, architecture notes, evaluation reports, demo scripts
│   └── demo-and-eval-notes.md         # Live judge flow, compatibility matrix, & benchmark logs
│
├── web/                               # Lightweight web UI / manual checker / demo console
│   ├── index.html
│   ├── style.css
│   └── script.js
│
└── extension/                         # Existing Chrome Manifest V3 extension (legacy/secondary)
    ├── manifest.json
    └── ...
```

---

## 4. Recommended Build & Audit Order (Hackathon Execution)

1. **Audit & Lock the Backend Contract:** Confirm `backend/feature_extraction.py`, `backend/predict.py`, `backend/main.py`, and `model/` artifacts, and lock a clean JSON response schema (`verdict`, `reasons[]`, model version/latency).
2. **Prove the P0 Android Loop:** Get *external app / ADB → Android `ACTION_VIEW` → local param strip → FastAPI → verdict UI → explicit browser handoff (with `finish()`)* working end-to-end on a physical device.
3. **Verify Fail-Safes & Fallbacks:** Test offline/timeout (`>2.5 s`) → `UNKNOWN` (*Unable to verify*) and `Share URL` / manual paste fallback for apps using internal WebViews or Custom Tabs.
4. **Add Secondary Polish & Metrics:** Layer in QR scanning if time permits, record real latency/FPR/interception notes, and update `README.md` so all docs match v1.1.