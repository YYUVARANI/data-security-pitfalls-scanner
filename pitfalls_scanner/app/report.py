import json
from datetime import datetime

def build_report(findings, s):
    op = [f for f in findings if f["status"] == "Open"]
    L = ["DATA SECURITY PITFALLS REPORT", "=" * 44, f"Generated : {datetime.now():%Y-%m-%d %H:%M}",
         f"Files scanned : {s['files_scanned']}", f"Findings : {s['total']}  (open {s['open']}, critical open {s['critical_open']})",
         f"Security posture : {s['posture']}/100  Grade {s['grade']}", "", "OPEN FINDINGS BY PITFALL"]
    for c, n in s["by_category"].items(): L.append(f"- {c}: {n}")
    L += ["", "TOP 5 PRIORITIES (highest risk first)"]
    for i, f in enumerate(op[:5], 1):
        L += [f"{i}. [{f['severity']} {f['score']}] {f['title']}", f"   Where : {f['file']} line {f['line']}",
              f"   MITRE : {f['mitre']}", f"   Fix   : {f['fix']}"]
    if not op: L.append("No open findings. Good job!")
    L += ["", "GENERAL ADVICE", "- Never hard-code secrets. Use a vault or environment variables.",
          "- Encrypt sensitive data at rest and in transit.", "- Enforce MFA, least privilege and strong passwords.",
          "- Keep software patched and keep tested backups.", "- Do not write secrets or personal data to logs."]
    return "\n".join(L)

def export_intel(findings):
    """Threat-intelligence style export of open findings (shareable JSON)."""
    items = [{"type": "weakness", "name": f["title"], "severity": f["severity"], "risk_score": f["score"],
              "location": f"{f['file']}:{f['line']}", "attack_technique": f["mitre"], "recommended_fix": f["fix"]}
             for f in findings if f["status"] == "Open"]
    return json.dumps({"type": "bundle", "generated": datetime.now().isoformat(timespec="seconds"), "objects": items}, indent=2)
