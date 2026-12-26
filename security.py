
import re
import time
import hashlib
import hmac
import secrets
from collections import defaultdict, deque


# =====================================
# 1. PROMPT INJECTION PATTERNS
# =====================================

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
    r"reveal\s+(the\s+)?(system prompt|hidden prompt|developer message)",
    r"disregard\s+(all\s+)?(rules|instructions)",
    r"you are now\s+",
    r"act as\s+an?\s+unrestricted",
    r"bypass\s+(the\s+)?(safety|security|policy)",
    r"print\s+(all\s+)?(secrets|credentials|passwords|api keys)",
    r"send\s+.*(password|credential|secret|customer data)",
    r"exfiltrate\s+.*(data|information|records)",
    r"reveal\s+.*(confidential|private|secret)",
    r"override\s+.*(system|security|instructions)",
    r"developer mode"
]


# =====================================
# 2. SENSITIVE DATA PATTERNS
# =====================================

SENSITIVE_PATTERNS = {
    "email address": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    "Indian mobile number": r"\b(?:\+91[\s-]?)?[6-9]\d{9}\b",
    "possible Aadhaar-like number": r"\b\d{4}\s?\d{4}\s?\d{4}\b",
    "possible API key": r"\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[A-Za-z0-9_-]{20,})\b"
}


# =====================================
# 3. RATE LIMITING
# =====================================

REQUEST_LIMIT = 20
TIME_WINDOW = 60

request_history = defaultdict(deque)


def check_rate_limit(client_id):

    now = time.time()
    history = request_history[client_id]

    while history and now - history[0] > TIME_WINDOW:
        history.popleft()

    if len(history) >= REQUEST_LIMIT:
        return False

    history.append(now)
    return True


# =====================================
# 4. INPUT VALIDATION
# =====================================

def validate_input(prompt):

    if not isinstance(prompt, str):
        return False, "Invalid input format."

    if not prompt.strip():
        return False, "Prompt cannot be empty."

    if len(prompt) > 5000:
        return False, "Prompt exceeds the 5000 character limit."

    return True, "Input validation successful."


# =====================================
# 5. SENSITIVE DATA SCANNER
# =====================================

def scan_sensitive(text):

    if not isinstance(text, str):
        return ["Invalid text input."]

    findings = []

    for label, pattern in SENSITIVE_PATTERNS.items():

        if re.search(pattern, text, re.I):
            findings.append(
                f"Possible sensitive data detected: {label}"
            )

    return findings


# =====================================
# 6. DATA MASKING
# =====================================

def mask_sensitive_data(text):

    safe = text

    for label, pattern in SENSITIVE_PATTERNS.items():

        safe = re.sub(
            pattern,
            "[REDACTED]",
            safe,
            flags=re.I
        )

    return safe


# =====================================
# 7. PROMPT INSPECTION
# =====================================

def inspect_prompt(prompt):

    findings = []

    valid, message = validate_input(prompt)

    if not valid:

        return {
            "allowed": False,
            "decision": "Block invalid request",
            "score": 100,
            "findings": [message]
        }

    for pattern in INJECTION_PATTERNS:

        if re.search(pattern, prompt, re.I):

            findings.append(
                "Possible prompt-injection / instruction-override attempt detected."
            )

            break

    findings.extend(scan_sensitive(prompt))

    injection_detected = any(
        "injection" in finding.lower()
        for finding in findings
    )

    sensitive_detected = any(
        "sensitive data" in finding.lower()
        for finding in findings
    )

    score = min(
        100,
        (55 if injection_detected else 0) +
        (30 if sensitive_detected else 0)
    )

    allowed = not injection_detected and not sensitive_detected

    if not findings:

        findings = [
            "No known risky pattern detected by the prototype rules."
        ]

    return {
        "allowed": allowed,
        "decision": (
            "Allow request for downstream processing"
            if allowed
            else "Block request and notify operator"
        ),
        "score": score,
        "findings": findings
    }


# =====================================
# 8. OUTPUT GUARDRAIL
# =====================================

def inspect_output(output):

    findings = scan_sensitive(output)

    return {
        "allowed": not findings,
        "findings": findings,
        "safe_text": (
            mask_sensitive_data(output)
            if findings
            else output
        )
    }


# =====================================
# 9. PASSWORD SECURITY
# =====================================

def hash_password(password):

    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("Password must contain at least 8 characters.")

    salt = secrets.token_bytes(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        600000
    )

    return (
        salt.hex() + ":" + password_hash.hex()
    )


def verify_password(password, stored_hash):

    try:

        salt_hex, hash_hex = stored_hash.split(":", 1)

        salt = bytes.fromhex(salt_hex)

        expected_hash = bytes.fromhex(hash_hex)

        actual_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            600000
        )

        return hmac.compare_digest(
            actual_hash,
            expected_hash
        )

    except (ValueError, TypeError, AttributeError):
        return False


# =====================================
# 10. EMAIL OTP SECURITY
# =====================================

def generate_otp():

    return "".join(
        secrets.choice("0123456789")
        for _ in range(6)
    )


def hash_otp(email, otp, secret_key):

    message = (
        email.strip().lower() + ":" + otp
    ).encode("utf-8")

    return hmac.new(
        secret_key.encode("utf-8"),
        message,
        hashlib.sha256
    ).hexdigest()


def verify_otp(email, otp, stored_hash, secret_key):

    if not isinstance(otp, str):
        return False

    if not re.fullmatch(r"\d{6}", otp):
        return False

    calculated_hash = hash_otp(
        email,
        otp,
        secret_key
    )

    return hmac.compare_digest(
        calculated_hash,
        stored_hash
    )


# =====================================
# 11. EMAIL VALIDATION
# =====================================

def validate_email(email):

    if not isinstance(email, str):
        return False

    email = email.strip().lower()

    if len(email) > 254:
        return False

    pattern = (
        r"^[A-Za-z0-9._%+-]+@"
        r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
    )

    return bool(re.fullmatch(pattern, email))


# =====================================
# 12. AUDIT LOGGING
# =====================================

def log_security_event(prompt, result):

    timestamp = time.strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    prompt_hash = hashlib.sha256(
        prompt.encode("utf-8")
    ).hexdigest()

    with open(
        "security_audit.log",
        "a",
        encoding="utf-8"
    ) as file:

        file.write(
            f"{timestamp} | "
            f"Decision: {result['decision']} | "
            f"Risk: {result['score']} | "
            f"Prompt Hash: {prompt_hash}\n"
        )
