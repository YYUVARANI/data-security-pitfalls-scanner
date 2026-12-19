import json, os
BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.path.join(BASE, "data", "state.json")
PENALTY = {"Critical": 10, "High": 6, "Medium": 3, "Low": 1}

def _load():
    if os.path.exists(STATE):
        with open(STATE) as f: return json.load(f)
    return {"status": {}}

def set_status(fid, status):
    s = _load(); s["status"][fid] = status
    with open(STATE, "w") as f: json.dump(s, f, indent=2)

def reset():
    if os.path.exists(STATE): os.remove(STATE)

def apply_status(findings):
    st = _load()["status"]
    for f in findings: f["status"] = st.get(f["id"], "Open")
    return findings

def summary(findings, files):
    open_f = [f for f in findings if f["status"] == "Open"]
    penalty = sum(PENALTY[f["severity"]] for f in open_f)
    posture = round(100 / (1 + penalty / 40))
    grade = "A" if posture >= 80 else "B" if posture >= 60 else "C" if posture >= 40 else "D" if posture >= 20 else "F"
    cats = {}
    for f in open_f: cats[f["category"]] = cats.get(f["category"], 0) + 1
    return {"files_scanned": files, "total": len(findings), "open": len(open_f),
            "critical_open": sum(1 for f in open_f if f["severity"] == "Critical"),
            "posture": posture, "grade": grade, "by_category": cats}
