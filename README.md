# 🔐 Data Security Common Pitfalls Scanner

A Cyber Intelligence project that scans a company folder for the most common data security mistakes, scores the risk, maps each finding to a **MITRE ATT&CK** technique, and produces a report and a shareable intel feed.

**Python standard library only. No pip install needed.**

![Dashboard](screenshot.png)

## ✨ Features
- Risk score (0-100) and security grade for the scanned folder
- Findings ranked by severity (Critical / High / Medium / Low)
- Each finding includes masked evidence, MITRE ATT&CK mapping and a fix suggestion
- Mark findings as **Fixed** or **Accept risk** and watch the posture score change
- Generate a text report and export threat intel as JSON
- Scan any folder by typing its path

## 🔎 Pitfalls Detected
1. Hard-coded passwords, API keys, AWS keys and private keys (code, `.env`, config)
2. Sensitive data in plain text: credit card (Luhn checked), Aadhaar, PAN
3. Plain-text and weak passwords in user files
4. Secrets and personal data written to log files
5. Insecure settings: MFA off, no encryption, no TLS, no backup, weak policy, debug on, public storage, logging off
6. Outdated software versions

## 🔄 Project Flow
Collect files → detect pitfalls → risk score + MITRE tag → prioritize → analyst marks Fixed / Accept risk → report + intel export

## ▶️ How to Run
```bash
cd pitfalls_scanner
python run.py
```
Then open **http://localhost:8000**. Stop with `Ctrl + C`.

## 🧪 Run Tests
```bash
python -m unittest discover -s tests -t .
```

## 📁 Structure
```
pitfalls_scanner/
├── app/             # scanner, detection rules, report, server
├── sample_company/  # demo files with intentional security mistakes
├── static/          # dashboard (HTML)
├── tests/           # unit tests
└── run.py
```

## ⚠️ Note
All credentials and personal data in `sample_company/` are **fake values created for learning and testing the scanner**.

## 🛠 Tech
Python • HTML/JS dashboard • MITRE ATT&CK

## 📜 License
MIT
