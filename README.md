🛡️ ThreatLens

Automated AI-Powered Phishing and QR Code Threat Detection System

Protect before you click. Understand every warning. Learn from every threat.

ThreatLens is an AI/ML-powered cybersecurity solution designed to detect and prevent phishing attacks, malicious URLs, and fraudulent QR codes in real time.

It aims to provide automated browsing protection through a Chrome extension that analyses links when users click them, identifies potential threats, and displays understandable warnings before users proceed to suspicious websites.

---

🚨 Problem Statement

Phishing links and fraudulent QR codes are increasingly used to deceive people into revealing sensitive information, stealing login credentials, and making unauthorised financial transactions.

Traditional URL-checking tools often require users to manually copy and paste suspicious links, making protection inconvenient and dependent on user awareness.

Furthermore, newly created phishing links and local scams may not be present in existing threat databases.

ThreatLens aims to solve this problem through automated, real-time threat detection and community-driven threat intelligence.

💡 Our Solution

ThreatLens brings together automated detection, Machine Learning, QR-code analysis, and community feedback into a unified security platform.

Key Features

- Automated Link Protection: Checks clicked links through a Chrome browser extension without requiring manual URL submission.
- AI/ML-Based Detection: Analyses URL characteristics to identify potentially malicious and phishing websites.
- QR Code Security: Detects suspicious and fraudulent URLs embedded in QR codes.
- Real-Time Warnings: Classifies detected links as No Threat Detected, Suspicious, or Dangerous and provides understandable reasons.
- Community-Based Reporting: Allows users to report missed threats and incorrect warnings.
- Continuous Improvement: Verified reports contribute to community blocklists and allowlists, as well as controlled future model retraining.
- Privacy-Focused Design: Minimises data collection and avoids storing complete browsing histories.

⚙️ How It Works

1. A user clicks a link or submits a QR-code image.
2. ThreatLens extracts and analyses the destination URL.
3. The detection engine checks local lists, cached results, and the Machine Learning model.
4. The system generates a threat assessment with understandable reasons.
5. The user receives an appropriate warning or can proceed when no threat is detected.
6. Users can report missed threats or false alarms.
7. Verified reports improve community threat lists and contribute to future model updates.

🏗️ System Architecture

ThreatLens consists of three major components:

1. Chrome Extension

- Detects clicked links.
- Checks destinations before navigation.
- Displays warnings and protection status.
- Supports reporting suspicious links.

2. Detection Engine and API

- Processes and normalises URLs.
- Uses allowlists and blocklists.
- Runs Machine Learning-based threat detection.
- Generates understandable threat explanations.

3. Web Application

- Provides manual URL checking.
- Supports QR-code scanning and analysis.
- Provides user dashboards and report tracking.
- Includes an administrative review and model management interface.

🧰 Technology Stack

Component| Technologies
Browser Extension| JavaScript, Chrome Manifest V3
Backend| Python, FastAPI, Uvicorn
Machine Learning| Scikit-learn, Pandas, Joblib
Frontend| HTML, CSS, JavaScript
QR Detection| jsQR
Database & Authentication| Supabase / Firebase
Development Tools| GitHub, VS Code

🧠 AI/ML Approach

ThreatLens uses URL-based features such as:

- URL length and domain length
- Number of dots, hyphens and digits
- Suspicious keywords
- HTTPS availability
- IP-address-based URLs
- Subdomain count
- Lookalike domain characteristics

The detection model is designed to identify suspicious URL patterns and classify potential threats.

Verified community reports are reviewed before being included in future training datasets. Model updates are evaluated before being promoted.

🔐 Privacy and Security

Privacy is an important part of ThreatLens.

- Only necessary link information is processed.
- URL query strings are removed by default.
- Complete browsing history is not collected.
- User reports undergo verification.
- Model updates follow an evaluation process.

👥 Team Code X

VYOM Edition 1 | GECCS | Software Track

Team Member| Responsibility
Sameha Patel| Machine Learning
Ibrahim Bajaem| Chrome Extension
Shubhangi Bobade| Web Application & QR
Shubham Chaudhari| Backend Development

🚀 Project Status

Currently: Under Development

ThreatLens is being developed as part of VYOM Edition 1.

Our development roadmap includes:

- Chrome extension and automated link checking.
- Machine Learning-based phishing detection.
- QR-code threat analysis.
- Web application and user dashboard.
- Community reporting and administrative review.
- Verified threat intelligence and model improvement.

Features and implementation details will be updated as development progresses.

🔮 Future Scope

- Multilingual threat explanations (English, Hindi and Marathi).
- Support for additional browsers.
- Improved brand impersonation detection.
- Advanced QR-code scanning.
- Collaboration with educational institutions and cybersecurity organisations.

---

🛡️ ThreatLens – A scam needs one click. We want to be there for it.

Developed by Team Code X | VYOM Edition 1
