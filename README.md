# VulnScan Mini

**VulnScan Mini** is a Python-based web vulnerability scanner built for educational and ethical cybersecurity learning. It provides a clean, modern, responsive web dashboard to safely scan authorized URLs for basic security misconfigurations, SQL Injection indicators, Reflected XSS, missing security headers, and insecure form endpoints.

## 🚀 Resume Line Example
"Developed VulnScan Mini, a Python-based web vulnerability scanner that analyzes URLs, parameters, forms, and security headers to identify possible SQL Injection, XSS, and web security misconfiguration risks."

## ✨ Features
- **SQL Injection Check:** Safely tests URL parameters for database error responses.
- **XSS Reflection Check:** Injects harmless marker strings to detect reflected unescaped input.
- **Security Headers Analysis:** Verifies the presence of crucial headers like CSP, HSTS, and X-Frame-Options.
- **Form Analysis:** Scans the page for forms and identifies insecure endpoints or missing HTTPS on password fields.
- **Risk Scoring:** Generates a 0-100 security score based on findings.
- **JSON Reports:** Allows downloading of scan reports.
- **Ethical Safeguards:** Enforces user consent, uses non-destructive payloads, and respects strict timeouts.

## 🛠️ Tech Stack
- **Backend:** Python 3, Flask, Requests, BeautifulSoup4
- **Frontend:** HTML5, CSS3 (CSS Variables, Flexbox/Grid), Vanilla JavaScript

## 📦 Installation & Usage

1. **Clone the repository and enter the directory:**
   ```bash
   cd vulnscan-mini
   ```

2. **Install requirements:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the application:**
   ```bash
   python app.py
   ```

4. **Access the dashboard:**
   Open your browser and navigate to: `http://127.0.0.1:5000`

## ⚠️ Ethical Disclaimer
**This tool is strictly for educational purposes and authorized testing only.**
You must only scan websites that you own, operate locally, or have explicit permission to test. Do not use this tool maliciously. The developers are not responsible for any misuse of this application.

## 📂 Project Structure
```text
vulnscan-mini/
├── app.py                 # Flask server and API endpoints
├── scanner.py             # Core vulnerability scanning logic
├── requirements.txt       # Python dependencies
├── README.md              # Project documentation
├── reports/               # Generated JSON scan reports
├── templates/
│   └── index.html         # Main dashboard UI
└── static/
    ├── style.css          # Dark theme CSS styling
    └── script.js          # Client-side AJAX and DOM rendering
```

## 🔮 Future Improvements
- Authentication security checks.
- CSRF token detection in forms.
- Cookie security analysis (HttpOnly, Secure flags).
- PDF report generation.
- Crawl multiple pages with a safe depth limit.
