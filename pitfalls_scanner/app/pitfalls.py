"""Detection rules for common data security pitfalls.
Each finding carries a MITRE ATT&CK technique so it works as threat intelligence."""
import re

SEV_SCORE = {"Critical": 90, "High": 70, "Medium": 45, "Low": 20}

WEAK_PASSWORDS = {"123456", "password", "password123", "admin", "admin123", "welcome1",
                  "qwerty", "letmein", "changeme", "12345678", "test123", "root123"}

# ---- 1. Hard-coded secrets -------------------------------------------------
SECRET_RE = re.compile(
    r"""(?i)[\w\-]*(password|passwd|pwd|secret|api[_-]?key|token|access[_-]?key)[\w\-]*["']?\s*[:=]\s*["']([^"'\s]{4,})["']""")
ENV_RE = re.compile(r"(?i)^\s*[\w.\-]*(password|secret|token|api[_-]?key)[\w.\-]*\s*=\s*(\S+)")
AWS_RE = re.compile(r"AKIA[0-9A-Z]{16}")
PRIVKEY_RE = re.compile(r"-----BEGIN (RSA |EC )?PRIVATE KEY-----")
PLACEHOLDER = ("<", "${", "your_", "xxxx", "example_")

# ---- 2. Sensitive personal data in plain text ------------------------------
CARD_RE = re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b")
AADHAAR_RE = re.compile(r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b")
PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
LOG_SECRET_RE = re.compile(r"(?i)\b(password|pwd|token)\s*[=:]\s*\S+")

def luhn_ok(num):
    d = [int(c) for c in num if c.isdigit()]
    if len(d) != 16: return False
    s = 0
    for i, x in enumerate(reversed(d)):
        if i % 2 == 1:
            x *= 2
            if x > 9: x -= 9
        s += x
    return s % 10 == 0

def mask(text):
    text = str(text)
    return text[:3] + "*" * max(3, len(text) - 3) if len(text) > 3 else "***"

def mask_digits(text):
    digits = re.sub(r"\D", "", text)
    return "*" * (len(digits) - 4) + digits[-4:]

def is_placeholder(v):
    return v.lower().startswith(PLACEHOLDER)

# ---- 3. Insecure configuration --------------------------------------------
CONFIG_CHECKS = [
    # key, bad-value test, title, severity, MITRE, fix
    ("mfa_enabled", lambda v: v is False, "Multi-factor authentication is disabled", "High",
     "T1078 Valid Accounts", "Turn on MFA for all users, especially admins."),
    ("encryption_at_rest", lambda v: v is False, "Data is not encrypted at rest", "Critical",
     "T1005 Data from Local System", "Enable disk/database encryption (AES-256)."),
    ("tls_enabled", lambda v: v is False, "Traffic is not encrypted (TLS off)", "High",
     "T1040 Network Sniffing", "Enable HTTPS/TLS 1.2+ everywhere."),
    ("backup_enabled", lambda v: v is False, "No backups configured", "High",
     "T1486 Data Encrypted for Impact", "Enable daily encrypted backups and test restore."),
    ("password_min_length", lambda v: isinstance(v, (int, float)) and v < 8, "Weak password policy", "Medium",
     "T1110 Brute Force", "Require 12+ characters and block common passwords."),
    ("debug", lambda v: v is True, "Debug mode enabled", "Medium",
     "T1190 Exploit Public-Facing Application", "Disable debug in production."),
    ("public_access", lambda v: v is True, "Storage is publicly accessible", "Critical",
     "T1530 Data from Cloud Storage", "Make storage private and use signed access."),
    ("logging_enabled", lambda v: v is False, "Audit logging is disabled", "Medium",
     "T1562 Impair Defenses", "Enable audit logs and ship them to a SIEM."),
    ("all_users_admin", lambda v: v is True, "Everyone has admin rights (excessive privilege)", "High",
     "T1078 Valid Accounts", "Apply least privilege and role-based access."),
    ("session_timeout_minutes", lambda v: isinstance(v, (int, float)) and v > 120, "Session timeout too long", "Low",
     "T1550 Use Alternate Authentication Material", "Use 15-30 minute idle timeout."),
]

def ver(v):
    return tuple(int(p) for p in re.findall(r"\d+", v))
