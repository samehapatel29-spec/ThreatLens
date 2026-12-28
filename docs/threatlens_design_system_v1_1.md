# ThreatLens — Design System & UI/UX Specification

**Version:** 1.1 · **Scope:** Android-First Link-Protection Checkpoint (VYOM Edition 1 · Team Code X)  
**Design Goal:** A modern, minimal, calm, and trustworthy interface that helps everyday users—including families, students, and older adults—pause before opening risky links without fear-mongering or visual clutter.

---

## 1. Design Principles

1. **Calm Clarity Over Alarm Fatigue:** Security tools lose trust when every screen feels like an emergency. Use generous whitespace, neutral surfaces, and strong semantic color **only** for actionable verdict states.
2. **Safe by Default (Friction Where It Matters):** On `SUSPICIOUS`, `DANGEROUS`, and `UNKNOWN` screens, **Back to safety** is always the high-contrast primary action. Continuing to the browser requires an intentional secondary tap—never an accidental muscle-memory click.
3. **Plain-Language Transparency:** Avoid jargon like *"heuristics," "RF score 0.82,"* or *"SSRF."* Pair every verdict with short, grounded reasons mapped directly from verified backend features (e.g., *"The link uses a raw IP address instead of a domain name."*).
4. **Honest Uncertainty (Fail-Safe UX):** Never use green checkmarks or "Safe" labels when a check cannot be completed. `NO_THREAT_DETECTED` reads *"No threat detected by this check. Stay alert."* Errors and timeouts (`>2.5 s`) always show the neutral-slate `UNKNOWN` (*"Unable to verify"*) state.
5. **Accessible & One-Handed Friendly:** Place primary decision buttons inside the lower thumb zone, maintain a minimum `48dp` touch target, ensure WCAG AA contrast (`≥ 4.5:1`), and never rely on color alone (always pair color with an icon + clear label).

---

## 2. Color Palette

Built around a deep slate-teal brand foundation (calm, technical, trustworthy) paired with four distinct semantic verdict palettes.

### Brand & Neutral Surfaces
| Token Name | Hex | Role / Usage |
| :--- | :--- | :--- |
| `brand-primary` | `#0F3D56` | Deep Teal — Headers, primary safe-exit buttons, active accents |
| `brand-accent` | `#0E7490` | Cyan Teal — Links, progress indicators, subtle highlights |
| `bg-canvas` | `#F8FAFC` | App background canvas (Light mode) |
| `bg-surface` | `#FFFFFF` | Cards, bottom sheets, input fields |
| `border-subtle` | `#E2E8F0` | Card outlines, dividers, secondary button borders |
| `text-primary` | `#0F172A` | Headlines, primary URL domain, key copy |
| `text-secondary` | `#475569` | Body copy, reason descriptions, helper text |
| `text-muted` | `#64748B` | Captions, metadata, truncated URL path |

### Semantic Verdict States
| Verdict State | Primary / Icon | Soft Background | Border / Accent | User-Facing Meaning |
| :--- | :--- | :--- | :--- | :--- |
| **`NO_THREAT_DETECTED`** | `#0F766E` (Teal-Green) | `#F0FDFA` | `#99F6E4` | No threat detected by this check. Stay alert. |
| **`SUSPICIOUS`** | `#B45309` (Amber) | `#FFFBEB` | `#FDE68A` | Warning signs found. Recommend going back. |
| **`DANGEROUS`** | `#B91C1C` (Crimson) | `#FEF2F2` | `#FECACA` | Potentially dangerous. Do not enter passwords/OTPs. |
| **`UNKNOWN` (Fail-Safe)** | `#475569` (Slate) | `#F1F5F9` | `#CBD5E1` | Unable to verify (timeout / offline / error). |

*(Dark mode note: If added post-MVP, invert `bg-canvas` to `#0B1220`, `bg-surface` to `#111827`, and shift verdict backgrounds to low-opacity tinted surfaces while preserving `≥ 4.5:1` contrast.)*

---

## 3. Typography

Uses **Inter** or Android's native **Roboto** (zero extra bundle weight, crisp legibility across devices) paired with **JetBrains Mono / Roboto Mono** strictly for inspected URLs.

| Style Token | Font / Weight | Size / Line Height | Usage |
| :--- | :--- | :--- | :--- |
| `Display / Verdict Title` | Sans / Bold (700) | `24sp / 30sp` | Primary verdict headline (*"Potentially dangerous link"*) |
| `Section Title` | Sans / SemiBold (600) | `18sp / 24sp` | Onboarding headers, bottom sheet titles |
| `Body Primary` | Sans / Regular (400) | `15sp / 22sp` | Main guidance copy, verdict caveats |
| `Reason Item` | Sans / Medium (500) | `14sp / 20sp` | Grounded plain-language reason bullets |
| `Button Label` | Sans / SemiBold (600) | `15sp / 20sp` | Action buttons (`Back to safety`, `Continue to browser`) |
| `Caption / Meta` | Sans / Regular (400) | `12sp / 16sp` | Privacy note, timeout cause, model caveat |
| `URL Hostname` | Mono / Bold (700) | `15sp / 22sp` | Highlighted registrable domain so users spot spoofing fast |
| `URL Path` | Mono / Regular (400) | `13sp / 18sp` | Safely truncated path (tracking params already stripped) |

**Anti-Spoofing URL Formatting Rule:** Always render the **hostname** in `URL Hostname` (bold, high contrast) and visually de-emphasize the scheme and truncated path in `text-muted` so lookalike domains cannot hide inside long URLs.

---

## 4. UI Components

### A. Verdict Banner Card
* **Structure:** Rounded card (`16dp` corner radius, `1dp` semantic border, `16dp` padding) containing:
  1. `32dp` semantic icon (shield-check / alert-triangle / shield-x / help-circle).
  2. `Display / Verdict Title` headline.
  3. Concise action-oriented guidance line.

### B. Inspected URL Pill (Sanitized Preview)
* **Structure:** Monospace container (`#F1F5F9` background, `12dp` radius) displaying the **hostname prominently** and the sanitized path truncated with ellipsis.
* **Subtle Badge:** Small caption underneath: *"Tracking parameters removed on device."*

### C. Reason List Card (Explainability)
* **Structure:** Clean vertical list separated by `8dp` spacing. Each row pairs a small subtle bullet icon with a single grounded sentence from the backend `reasons[]` payload.
* **Empty State:** Hidden on `NO_THREAT_DETECTED` when no risk reasons exist.

### D. Action Button Hierarchy (Lower Thumb Zone)
* **Primary Button (`Back to safety` on warnings / `Continue to browser` on clean):** Full-width, `52dp` height, `12dp` radius, solid `#0F3D56` (or `#B91C1C` on `DANGEROUS` if emphasizing exit).
* **Secondary / Override Button (`Continue anyway` / `Open in browser`):** Full-width or compact outlined button (`1dp` `#CBD5E1`), `48dp` height, muted `#475569` text.
* **Text / Tertiary Action (`Retry check`, `Scan manually`):** Centered `48dp` tap target, `#0E7490` text.

### E. Screen Inventory & Required States
1. **Onboarding:** ThreatLens shield mark, 2-line value summary, privacy promise (*"Never reads messages"*), honest limitation note, primary **`Set as link handler`** button, secondary **`Skip to manual scan`**.
2. **Checking State:** Indeterminate progress ring in `brand-accent`, hostname preview, text *"Checking link…"*, strict `2.5 s` timeout active (navigation held).
3. **Verdict Screens (`NO_THREAT_DETECTED`, `SUSPICIOUS`, `DANGEROUS`):** Verdict Banner Card → Inspected URL Pill → Reason List Card (when applicable) → Bottom Action Buttons.
4. **Fail-Safe Screen (`UNKNOWN`):** Slate Banner Card (*"Unable to verify"*), brief cause (timeout / offline / server error), **`Back to safety`** + **`Retry check`**, optional explicit confirm to open in browser. Never auto-opens.
5. **Manual Scan / Fallback Input:** Clean URL text field with paste icon, inline validation feedback, full-width **`Scan link`** button, routing into the exact same Checking → Verdict flow.

### F. Spacing & Layout Grid
* **Base Unit:** `4dp` grid (`8dp` tight, `16dp` standard padding, `24dp` section gap).
* **Screen Margins:** `20dp` horizontal padding on mobile viewports.
* **Motion:** Subtle fade/slide transitions (`150–200ms`); no distracting bounce animations during security checks.