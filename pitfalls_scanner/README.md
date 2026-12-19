# Data Security Common Pitfalls Scanner (Cyber Intelligence project)

Scans a sample company folder for the most common data security mistakes, scores the risk,
maps each finding to a MITRE ATT&CK technique and produces a report and a shareable intel feed.
Python standard library only. No pip install needed.

## Run (VS Code)
1. Unzip, File > Open Folder > the folder that contains run.py
2. Terminal:   py run.py       (or python run.py)
3. Open http://localhost:8000
4. Stop with Ctrl+C

## Test
    py -m unittest discover -s tests -t .

## Pitfalls detected
1. Hard-coded passwords, API keys, AWS keys, private keys (code, .env, config)
2. Sensitive data in plain text: credit card (Luhn checked), Aadhaar, PAN
3. Plain-text and weak passwords in user files
4. Secrets and personal data written to log files
5. Insecure settings: MFA off, no encryption, no TLS, no backup, weak policy,
   debug on, public storage, logging off, everyone admin
6. Outdated software versions

## Project flow
Collect files -> detect pitfalls (app/pitfalls.py, app/scanner.py) -> risk score + MITRE tag
-> prioritize -> analyst marks Fixed / Accept risk -> report + intel export.

## Try it
1. Dashboard shows posture score, grade (F at start) and findings sorted by risk.
2. Click Fixed on a Critical finding: posture score goes up.
3. Use the severity filter. Click Generate Report and Export Intel (JSON).
4. Type any folder path in the box and click Scan to scan your own folder.
5. Reset Demo to start again.
