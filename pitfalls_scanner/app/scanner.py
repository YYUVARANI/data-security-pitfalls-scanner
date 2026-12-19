import csv, hashlib, json, os, re
from . import pitfalls as P

SCAN_EXT = {".py", ".js", ".json", ".csv", ".log", ".txt", ".ini", ".yml", ".yaml", ".cfg", ".env"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".vscode", "venv", ".venv"}
FIXES = {
 "Hard-coded secret": "Move secrets to environment variables or a vault, then rotate the exposed secret.",
 "Sensitive data in plain text": "Encrypt or tokenize the data, and mask it (show last 4 digits only).",
 "Sensitive data in logs": "Never log secrets or personal data. Mask values before logging.",
 "Weak or plain-text passwords": "Store passwords as salted hashes (bcrypt/argon2) and enforce a strong policy.",
 "Outdated software": "Patch or upgrade to the minimum safe version.",
}

def _find(category, title, sev, file, line, evidence, mitre, fix, count=1):
    fid = hashlib.md5(f"{file}|{line}|{title}".encode()).hexdigest()[:8]
    return {"id": fid, "category": category, "title": title, "severity": sev,
            "score": P.SEV_SCORE[sev], "file": file, "line": line, "evidence": evidence,
            "count": count, "mitre": mitre, "fix": fix}

def _lines(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read().splitlines()
    except OSError:
        return []

def scan_secrets(rel, lines, is_env):
    out = []
    for n, line in enumerate(lines, 1):
        m = P.AWS_RE.search(line)
        if m:
            out.append(_find("Hard-coded secret", "AWS access key in file", "Critical", rel, n,
                             P.mask(m.group()), "T1552.001 Credentials In Files", P_fix("Hard-coded secret"))); continue
        if P.PRIVKEY_RE.search(line):
            out.append(_find("Hard-coded secret", "Private key stored in file", "Critical", rel, n,
                             "-----BEGIN PRIVATE KEY-----", "T1552.004 Private Keys", P_fix("Hard-coded secret"))); continue
        m = P.SECRET_RE.search(line) or (P.ENV_RE.search(line) if is_env else None)
        if m:
            val = m.group(2).strip("\"'")
            if P.is_placeholder(val): continue
            sev = "Critical" if (val.lower() in P.WEAK_PASSWORDS or "key" in line.lower()) else "High"
            out.append(_find("Hard-coded secret", "Hard-coded password / key / token", sev, rel, n,
                             f"{m.group(1)} = {P.mask(val)}", "T1552.001 Credentials In Files", P_fix("Hard-coded secret")))
    return out

def P_fix(cat): return FIXES[cat]

def scan_personal(rel, lines, is_log):
    cat = "Sensitive data in logs" if is_log else "Sensitive data in plain text"
    hits = {"Credit card number": [], "Aadhaar number": [], "PAN number": []}
    for n, line in enumerate(lines, 1):
        work = line
        for m in P.CARD_RE.finditer(line):
            if P.luhn_ok(m.group()):
                hits["Credit card number"].append((n, P.mask_digits(m.group())))
                work = work.replace(m.group(), " ")
        for m in P.AADHAAR_RE.finditer(work):
            hits["Aadhaar number"].append((n, P.mask_digits(m.group())))
        for m in P.PAN_RE.finditer(work):
            hits["PAN number"].append((n, m.group()[:2] + "******" + m.group()[-1]))
    sev = {"Credit card number": "Critical", "Aadhaar number": "Critical", "PAN number": "High"}
    out = []
    for kind, items in hits.items():
        if items:
            out.append(_find(cat, f"{kind}s exposed ({len(items)} found)", sev[kind], rel, items[0][0],
                             f"e.g. {items[0][1]}", "T1005 Data from Local System", FIXES[cat], len(items)))
    return out

def scan_log_secrets(rel, lines):
    hits = [(n, l) for n, l in enumerate(lines, 1) if P.LOG_SECRET_RE.search(l)]
    if not hits: return []
    m = P.LOG_SECRET_RE.search(hits[0][1])
    return [_find("Sensitive data in logs", f"Passwords/tokens written to logs ({len(hits)} found)", "High", rel,
                  hits[0][0], f"e.g. {m.group(1)}=***", "T1552 Unsecured Credentials", FIXES["Sensitive data in logs"], len(hits))]

def scan_password_csv(rel, path):
    out = []
    try:
        with open(path, newline="", encoding="utf-8", errors="ignore") as f:
            rows = list(csv.DictReader(f))
    except OSError:
        return out
    if not rows or "password" not in [h.lower() for h in rows[0].keys()]: return out
    key = [h for h in rows[0].keys() if h.lower() == "password"][0]
    pw = [r[key] for r in rows if r.get(key)]
    weak = [p for p in pw if p.lower() in P.WEAK_PASSWORDS or len(p) < 8]
    out.append(_find("Weak or plain-text passwords", f"Passwords stored in plain text ({len(pw)} accounts)",
                     "Critical", rel, 2, f"e.g. {P.mask(pw[0])}", "T1552.001 Credentials In Files",
                     FIXES["Weak or plain-text passwords"], len(pw)))
    if weak:
        out.append(_find("Weak or plain-text passwords", f"Weak passwords in use ({len(weak)} accounts)", "High",
                         rel, 2, f"e.g. {P.mask(weak[0])}", "T1110 Brute Force",
                         "Force a password reset and block common passwords.", len(weak)))
    return out

def _walk_json(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k, v
            yield from _walk_json(v)
    elif isinstance(obj, list):
        for i in obj: yield from _walk_json(i)

def scan_json(rel, lines):
    out = []
    try:
        data = json.loads("\n".join(lines))
    except ValueError:
        return out
    for key, test, title, sev, mitre, fix in P.CONFIG_CHECKS:
        for k, v in _walk_json(data):
            if k == key and test(v):
                ln = next((i for i, l in enumerate(lines, 1) if f'"{key}"' in l), 1)
                out.append(_find("Insecure configuration", title, sev, rel, ln, f"{key} = {json.dumps(v)}", mitre, fix))
    for k, v in _walk_json(data):
        if k == "software" and isinstance(v, list):
            for s in v:
                try:
                    if P.ver(s["version"]) < P.ver(s["min_safe"]):
                        ln = next((i for i, l in enumerate(lines, 1) if s["name"] in l), 1)
                        out.append(_find("Outdated software", f"Outdated {s['name']} {s['version']}", "High", rel, ln,
                                         f"{s['version']} < safe {s['min_safe']}", "T1190 Exploit Public-Facing Application",
                                         FIXES["Outdated software"]))
                except (KeyError, ValueError):
                    pass
    return out

def scan_folder(root):
    findings, files = [], 0
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for name in fn:
            ext = os.path.splitext(name)[1].lower()
            is_env = name.startswith(".env") or ext == ".env"
            if not (is_env or ext in SCAN_EXT): continue
            path = os.path.join(dp, name)
            if os.path.getsize(path) > 1_000_000: continue
            rel = os.path.relpath(path, root).replace("\\", "/")
            lines = _lines(path); files += 1
            is_log = ext == ".log"
            if ext == ".json": findings += scan_json(rel, lines)
            if ext == ".csv": findings += scan_password_csv(rel, path)
            if is_log: findings += scan_log_secrets(rel, lines)
            else: findings += scan_secrets(rel, lines, is_env)
            if ext != ".json": findings += scan_personal(rel, lines, is_log)
    findings.sort(key=lambda f: -f["score"])
    return findings, files
