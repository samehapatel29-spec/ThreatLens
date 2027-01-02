# ThreatLens — Project Progress Tracker

> **Single source of truth** for build progress across all phases. Update this file at the end of every development session.
> **Last updated:** 2027-01-02 · **Branch:** `feature/ml-reason-mapping` · **Tracker owner:** Sameha Patel (ML · Integration · Testing)
> **Repo:** `github.com/samehapatel29-spec/ThreatLens` · **Event:** VYOM Edition 1 · **Team:** Code X

---

## How to update this file (30 seconds per session)

1. Move the affected row in §1–§4 to its correct status using the labels below.
2. Add one line to the **Session Update Log (§8)**: `YYYY-MM-DD · owner · what changed · evidence`.
3. Only move a task to **VERIFIED** if you can name a file or a test/command output that proves it.
4. Keep every fact traceable: link a file path or quote a command result.

## Status legend

| Label | Meaning |
| :--- | :--- |
| **VERIFIED** | Done and proven by repository evidence or a passing test/command. |
| **IN PROGRESS** | Partially implemented or implemented but not yet validated. |
| **PENDING** | Not started; no blocker other than time/priority. |
| **BLOCKED** | Cannot proceed until an external dependency is resolved (recorded in §4/§5). |
| **DEFERRED** | Intentionally excluded from the MVP (post-hackathon). |

Plan reference: [docs/threatlens_project_tasks_execution_plan_v1_1.md](docs/threatlens_project_tasks_execution_plan_v1_1.md) (task IDs P1-xx … P7-xx).
Contract reference: [ARCHITECTURE.md](ARCHITECTURE.md).

---

## 1. Verified complete (evidence-backed)

| ID | Task | Owner | Evidence |
| :--- | :--- | :--- | :--- |
| P1-03 | Freeze `POST /api/v1/analyze` contract (`request_id`, `verdict`, `score`, `model_version`, `reasons[]`) | Shubham, Sameha | Contract in [ARCHITECTURE.md](ARCHITECTURE.md); implemented in [backend/main.py](backend/main.py) |
| P1-05 | Root docs aligned to Android-first v1.1 (`README.md`, `RULES.md`, `ARCHITECTURE.md`) | Sameha | Execution plan v1.1 records `[x]` |
| P4-01 | Server-side URL validation (http/https only, ≤2048 chars, reject `userinfo`, no outbound fetch) + no SSRF | Shubham, Sameha | One shared lexical validator `validate_url()` in [backend/predict.py](backend/predict.py), reused by the request schema in [backend/main.py](backend/main.py) (`URLRequest`); rejects scheme-less input, embedded `userinfo`, whitespace, malformed hosts, invalid IPv4/labels and bad ports; **valid IPv6 literals preserved**; purely lexical (no DNS/outbound fetch) ⇒ SSRF-safe; suites [backend/tests/test_api_security.py](backend/tests/test_api_security.py) + [backend/tests/test_url_validation.py](backend/tests/test_url_validation.py); `pytest backend/tests -q` → **160 passed** |
| P4-02 | Load ML model once at startup (not per request); clean failure if artifact missing | Shubham, Sameha | `load_model()` + FastAPI `lifespan` in [backend/predict.py](backend/predict.py), [backend/main.py](backend/main.py); model hash verified (below) |
| P4-03 | Mandatory ML leakage audit (dedup, group-aware split by registrable domain) | Sameha | [testing/ml_audit_report.md](testing/ml_audit_report.md), [testing/domain_split_audit.py](testing/domain_split_audit.py), [testing/apex_bias_experiment_results.json](testing/apex_bias_experiment_results.json) |
| P4-05 | Feature-to-reason mapper emits only genuinely computed signals | Shubham, Sameha | [backend/reason_mapping.py](backend/reason_mapping.py); wired in [backend/main.py](backend/main.py); `pytest backend/tests -q` → **49 passed** |
| — | Four verdicts implemented (`NO_THREAT_DETECTED`, `SUSPICIOUS`, `DANGEROUS`, `UNKNOWN`) | Sameha | [backend/predict.py](backend/predict.py); [backend/tests/test_inference_correction.py](backend/tests/test_inference_correction.py) |
| — | PSL-based exact verified-domain allowlist (exact apex + plain `www.` only) | Sameha | [backend/predict.py](backend/predict.py); regression tests; 14/14 curated domains → `NO_THREAT_DETECTED` |
| — | Model/API failure ⇒ `UNKNOWN`, checked **before** the allowlist (fail-safe) | Sameha | [backend/predict.py](backend/predict.py); `test_*_model_failure` tests pass |
| — | Production model unchanged | Sameha | `models/phishing_model.joblib` SHA-256 prefix `725b3e6454a811f9` == `models/backups/phishing_model_baseline_2026-12-14.joblib`; not modified in `git status` |

---

## 2. Implemented — pending validation

| ID | Task | Owner | What exists | What is still unvalidated |
| :--- | :--- | :--- | :--- | :--- |
| P1-01 | Backend/ML inventory note | Shubham, Sameha | Audit content in [testing/ml_audit_report.md](testing/ml_audit_report.md), [testing/technical_research.md](testing/technical_research.md) | No dedicated `docs/` inventory note yet |
| P1-04 | Feature-to-Reason Mapping Contract | Sameha | Implemented: `IP_HOST`, `NO_HTTPS_SENSITIVE`, `AT_SYMBOL`, `SUSPICIOUS_KEYWORDS`, `NO_HTTPS`, `MODEL_HIGH_RISK/MEDIUM_RISK`, `APEX_AMBIGUOUS`, `MODEL_UNAVAILABLE`, `ALLOWLISTED_VERIFIED_DOMAIN` | Contract codes `TYPOSQUATTING_BRAND` and `RECENT_DOMAIN_AGE` are **not computable** from the current 13 features (see L-06) |
| P4-04 | Hard-negative legitimate URL tests + threshold tuning | Sameha | 14 curated Indian domains verified; thresholds provisionally `0.30 / 0.70` | Candidate FPR criterion unmet; thresholds untuned — see B-01/B-08 |
| P2-04 | HTTPS-only transport + redacted logging | Shubham, Ibrahim | Backend logs no raw URLs (`backend/main.py`, `backend/predict.py`) | Android transport handling unverifiable (no Android module) |
| P6-02 | Fail-safe fault injection | All | Backend fail-safe proven (model failure ⇒ `UNKNOWN`) | Airplane-mode / timeout / 5xx fault injection on Android not run |

---

## 3. Pending tasks — by development phase

### Phase 1 — Setup, Repo Audit & Contract Freeze

| ID | Task | Owner | Status |
| :--- | :--- | :--- | :--- |
| P1-01 | Backend/ML inventory note in `docs/` | Shubham, Sameha | IN PROGRESS |
| P1-02 | Initialize Android Kotlin project (`android/`) | Ibrahim, Shubhangi | BLOCKED (B-09) |
| P1-03 | Freeze API contract | Shubham, Sameha | VERIFIED |
| P1-04 | Feature-to-Reason Mapping Contract | Sameha | IN PROGRESS |
| P1-05 | Root docs aligned | Sameha | VERIFIED |

### Phase 2 — Authentication, Consent & Trust Boundary

| ID | Task | Owner | Status |
| :--- | :--- | :--- | :--- |
| P2-01 | User accounts / login / cloud auth | Team | DEFERRED |
| P2-02 | Android `ROLE_BROWSER` consent flow | Ibrahim | BLOCKED (B-09) |
| P2-03 | Zero-permission `AndroidManifest.xml` audit | Ibrahim, Sameha | BLOCKED (B-09) |
| P2-04 | HTTPS-only transport + redacted logging | Shubham, Ibrahim | IN PROGRESS (backend portion done) |

### Phase 3 — Android Link-Interception Loop & Privacy Sanitizer

| ID | Task | Owner | Status |
| :--- | :--- | :--- | :--- |
| P3-01 | `ACTION_VIEW` intent filters (http/https) | Ibrahim | BLOCKED (B-09) |
| P3-02 | Local URL validator & privacy parameter stripper | Ibrahim | BLOCKED (B-09) |
| P3-03 | Loop-free browser handoff | Ibrahim | BLOCKED (B-09) |
| P3-04 | `onNewIntent` / repeated taps / no-browser edge cases | Ibrahim | BLOCKED (B-09) |
| P3-05 | Critical-path decision gate (real-device routing) | Team | BLOCKED (B-09) |

### Phase 4 — Backend Inference API, ML Audit & Explainability

| ID | Task | Owner | Status |
| :--- | :--- | :--- | :--- |
| P4-01 | Server-side URL validation + no SSRF | Shubham, Sameha | VERIFIED |
| P4-02 | Load model once at startup | Shubham, Sameha | VERIFIED |
| P4-03 | ML leakage audit | Sameha | VERIFIED |
| P4-04 | Hard-negative tests + threshold tuning | Sameha | IN PROGRESS (B-01, B-08) |
| P4-05 | Wire feature-to-reason mapper | Shubham, Sameha | VERIFIED |

### Phase 5 — Android UI, Fail-Safe `UNKNOWN` UX & Fallbacks

| ID | Task | Owner | Status |
| :--- | :--- | :--- | :--- |
| P5-01 | Onboarding / Checking / Verdict screens | Shubhangi | BLOCKED (B-09) |
| P5-02 | Retrofit client, 2.5 s timeout, errors ⇒ `UNKNOWN` | Shubham, Ibrahim | BLOCKED (B-09) |
| P5-03 | Fail-safe UX (`UNKNOWN` never green/safe) | Shubhangi | BLOCKED (B-09) |
| P5-04 | Manual Scan / Paste URL fallback | Shubhangi, Ibrahim | BLOCKED (B-09) |
| P5-05 | On-device QR scanner | Shubhangi | PENDING |
| P5-06 | Minimal local scan history | Shubhangi | PENDING |

### Phase 6 — QA, Privacy Verification & Demo Readiness

| ID | Task | Owner | Status |
| :--- | :--- | :--- | :--- |
| P6-01 | URL validation & privacy-stripping matrix | Ibrahim, Shubham | BLOCKED (B-09); backend subset covered by B-03 (resolved) |
| P6-02 | Fail-safe fault injection | All | IN PROGRESS |
| P6-03 | Source-app compatibility matrix | Ibrahim, Shubhangi | BLOCKED (B-09) |
| P6-04 | Freeze release candidate APK + tag | Sameha | PENDING |
| P6-05 | Live rehearsals + demo deck/video | All | PENDING |

### Phase 7 — Post-Hackathon Roadmap

| ID | Task | Status |
| :--- | :--- | :--- |
| P7-01 | Community reporting + moderation queue | DEFERRED |
| P7-02 | Versioned batch retraining & promotion with rollback | DEFERRED |
| P7-03 | Accounts, cloud sync, multilingual UI | DEFERRED |

---

## 4. Blocked

| ID | Blocker | Impact | Unblock action |
| :--- | :--- | :--- | :--- |
| B-09 | No Android module in this workspace (no Kotlin/Java files) | All Phase 1 (P1-02), Phase 2, Phase 3, Phase 5, and most of Phase 6 cannot be verified here | Provide the Android repo/module or point to its location |
| B-10 | Render service URL not provided | Deployed-API smoke test and live Android↔backend integration unverifiable | Share the deployed `https://…/api/v1/analyze` base URL |

---

## 5. Known bugs, blockers & technical limitations

| ID | Severity | Area | Description | Evidence |
| :--- | :--- | :--- | :--- | :--- |
| B-01 | HIGH | ML | Apex-correction candidate is **not promotable**: verified-domain holdout FPR @0.5 = 3/6 = **0.50** for both baseline and candidate (bar is ≤5%) | [testing/apex_bias_experiment_results.json](testing/apex_bias_experiment_results.json) |
| B-02 | MEDIUM | ML | Candidate evaluation gaps: holdout n=6 (unreliable); the 13,853-row expanded apex list was never used in training; no apex-slice phishing recall; no FPR-at-threshold reported | [testing/run_apex_bias_experiment.py](testing/run_apex_bias_experiment.py), [testing/candidate_dataset_preparation_plan.md](testing/candidate_dataset_preparation_plan.md) |
| B-03 | MEDIUM | Backend/Integration | **RESOLVED 2027-01-02** — non-`http(s)` schemes, scheme-less input, embedded `userinfo`, missing/malformed hosts, invalid IPv4/labels, bad ports and leading/trailing whitespace are now **rejected** by one shared validator before inference (was: accepted, only length enforced). Probes `ftp://example.com`, `javascript:alert(1)`, `https://user:pass@example.com`, `example.com` → HTTP **422**. Valid IPv6 literals are preserved; no outbound fetch ⇒ low SSRF risk | [backend/predict.py](backend/predict.py) (`validate_url`); [backend/main.py](backend/main.py) (`URLRequest`); [backend/tests/test_api_security.py](backend/tests/test_api_security.py), [backend/tests/test_url_validation.py](backend/tests/test_url_validation.py); `pytest backend/tests -q` → 160 passed |
| B-04 | LOW | ML | Residual model false negative: `https://paytm.com.evil.com` → `NO_THREAT_DETECTED` (score 0.0097). The verdict layer is model-driven for non-apex, non-allowlisted hosts | Probe run 2027-01-02 |
| B-05 | LOW | Frontend (legacy) | [frontend/script.js](frontend/script.js) compares `data.prediction === "Phishing"` (int vs string) → legacy web UI always shows “safe” | Source inspection |
| B-06 | INFO | Data | The 97 `.bank.in` RBI domains are source-listed only, **not** independently verified → deliberately excluded from the allowlist | [dataset/rbi_verified_bank_domains.csv](dataset/rbi_verified_bank_domains.csv) |
| B-07 | LOW | ML | `model_version` is a hardcoded default (`phishing-model-v1`); the artifact stores no version field | [backend/predict.py](backend/predict.py) |
| B-08 | LOW | ML | Verdict thresholds `0.30 / 0.70` are provisional and untuned | [backend/predict.py](backend/predict.py) |
| L-06 | INFO | ML | Contract reasons `TYPOSQUATTING_BRAND` and `RECENT_DOMAIN_AGE` cannot be computed: no such features exist in the frozen 13-feature extractor | [backend/feature_extraction.py](backend/feature_extraction.py) |

---

## 6. ML audit findings & testing evidence (latest)

**Root cause — apex-domain bias.** In `dataset/PhiUSIIL_Phishing_URL_Dataset.csv`, **0 / 134,850** legitimate URLs have `subdomain_count == 0`, while **13,908** phishing URLs do → the model learns a deterministic rule `subdomain_count == 0 ⇒ Phishing` (150/150 trees). This produces false positives on legitimate apex domains (e.g. `https://paytm.com` at probability `1.0`). Source: [testing/dataset_bias_correction_plan.md](testing/dataset_bias_correction_plan.md).

**Mitigation shipped (Phase 1 inference layer).** The verdict layer corrects the deployed behaviour without touching the model:
- Verified allowlist (exact apex / plain `www.`), apex-ambiguity guard, four verdicts, fail-safe `UNKNOWN` — see §1.

**Verification evidence collected on 2027-01-02:**

| Check | Command / source | Result |
| :--- | :--- | :--- |
| Backend test suite | `.\.venv\Scripts\python.exe -m pytest backend/tests -q` | **49 passed** |
| Model integrity | SHA-256 compare vs backup | `725b3e6454a811f9` identical; git shows file unmodified |
| Model load | `joblib.load` inspection | `classes=[0,1]`, `n_features=13`, `n_estimators=150`, feature order matches `FEATURE_NAMES` |
| Legit Indian apex domains (14) | `predict_url` run | 14/14 → `NO_THREAT_DETECTED`, reason `ALLOWLISTED_VERIFIED_DOMAIN` (raw score left unchanged) |
| Apex collisions | `predict_url` run | `nipgl.com`, `bbavry.gq`, `paytms.com` → `UNKNOWN` |
| Dangerous (corroborated apex) | `predict_url` run | `http://secure-login-verify-paytm.xyz` → `DANGEROUS` |
| Suspicious | `predict_url` run | `https://paytm.com@evil.com` → `SUSPICIOUS` |
| Deceptive / lookalike hosts | `predict_url` / allowlist check | Not allowlisted: `paytm.com.evil.com`, `paytm.com@evil.com`, `paytm.com-secure.net`, `paytms.com`, `login.paytm.com` |
| RBI domains | allowlist check | 97/97 `allowlisted=False` |
| Fail-safe | model path forced missing | `UNKNOWN` / `score=None` / `MODEL_UNAVAILABLE` (allowlisted **and** non-allowlisted) |
| Candidate model | [testing/apex_bias_experiment_results.json](testing/apex_bias_experiment_results.json) | Overall metrics ≈ baseline; verified-holdout FPR 0.50 for both → not promotable |

---

## 7. Team-wide deliverables

| Member | Responsibility | Key artifacts | Status |
| :--- | :--- | :--- | :--- |
| **Sameha Patel** | ML · Integration · Testing | [backend/predict.py](backend/predict.py), [backend/reason_mapping.py](backend/reason_mapping.py), [backend/tests/](backend/tests/), [testing/ml_audit_report.md](testing/ml_audit_report.md), [testing/apex_bias_experiment_results.json](testing/apex_bias_experiment_results.json), this tracker | VERIFIED (backend/ML layer) |
| **Shubham Chaudhari** | Backend development | [backend/main.py](backend/main.py) (`/api/v1/analyze`, `/analyze`), [backend/feature_extraction.py](backend/feature_extraction.py), [render.yaml](render.yaml) | IN PROGRESS (P4-01) |
| **Ibrahim Bajaem** | Chrome extension | [extension/](extension/) (`manifest.json`, `popup.js`) | PENDING (Android pieces BLOCKED) |
| **Shubhangi Bobade** | Web application & QR | [frontend/](frontend/) | PENDING (Android pieces BLOCKED) |

**Shared datasets / artifacts:** [dataset/curated_legitimate_apex_v1.csv](dataset/curated_legitimate_apex_v1.csv) (14 VERIFIED), [dataset/rbi_verified_bank_domains.csv](dataset/rbi_verified_bank_domains.csv) (97, unverified), [dataset/candidate_apex_legitimate/legitimate_apex_urls_expanded.csv](dataset/candidate_apex_legitimate/legitimate_apex_urls_expanded.csv) (13,853 apex-verified, legitimacy not verified), `models/phishing_model.joblib` (production), 3 candidate models (not promoted).

---

## 8. Session update log

| Date | Owner | Change | Evidence |
| :--- | :--- | :--- | :--- |
| 2026-12-14 | Sameha / Shubham | Production model baseline produced | `models/backups/phishing_model_baseline_2026-12-14.joblib` |
| 2026-12-… | Sameha | Dataset bias / apex audit + candidate experiments | [testing/ml_audit_report.md](testing/ml_audit_report.md), [testing/dataset_bias_correction_plan.md](testing/dataset_bias_correction_plan.md), [testing/apex_bias_experiment_results.json](testing/apex_bias_experiment_results.json) |
| 2027-01-02 | Sameha | Phase 1 inference correction: startup model load, PSL exact allowlist, apex guard, 4 verdicts, fail-safe `UNKNOWN`, grounded reasons, `/api/v1/analyze` | `pytest backend/tests -q` → 49 passed |
| 2027-01-02 | Sameha | Fail-safe ordering fix (model failure checked before allowlist) + regression test | 49 passed (incl. `test_allowlisted_domain_returns_unknown_on_model_failure`) |
| 2027-01-02 | Sameha | Final verification: model integrity, Indian domains, apex/deceptive cases, RBI non-allowlisting, scheme probe | §6 evidence table; B-03 recorded |
| 2027-01-02 | Sameha | Created this central tracker (no prior tracker found) | This file |
| 2027-01-02 | Shubham (Backend) | Strict server-side URL validation + SSRF hardening: `URLRequest` validator rejects non-`http(s)` schemes, embedded `userinfo`, missing hostnames, malformed/out-of-range ports and leading/trailing whitespace (≤2048 unchanged); legacy `/analyze` no longer echoes the raw URL (data minimisation); `AnalyzeResponse.verdict` frozen to a `Literal` enum; runtime model/PSL/allowlist paths anchored to the repo root so they resolve from any working directory. **B-03 resolved.** | [backend/main.py](backend/main.py), [backend/predict.py](backend/predict.py), [backend/tests/test_api_security.py](backend/tests/test_api_security.py); `pytest backend/tests -q` → **104 passed**; `git diff --check` clean |
| 2027-01-02 | Shubham (Backend) | **Unified URL validation reconciliation (P4-01/B-03).** One shared lexical validator `validate_url()` in `backend/predict.py` now serves both the API boundary (`backend/main.py`) and the inference layer — no duplicated validation. Strict contract (http/https only, reject scheme-less input, leading/trailing whitespace, embedded `userinfo`, missing hostname, invalid ports, ≤2048) merged with remote hostname checks (malformed hostnames, invalid IPv4, invalid labels) while **preserving valid IPv6 literals** (spec does not prohibit them). Local repo-root runtime paths retained; API contract unchanged (4 verdicts, `Literal` enum, no raw URL in legacy `/analyze`, fail-safe `UNKNOWN`). Both test suites retained ([test_api_security.py](backend/tests/test_api_security.py), [test_url_validation.py](backend/tests/test_url_validation.py)). | `pytest backend/tests -q` → **160 passed, 0 failed**; `git diff --check` clean |
