"""Local password strength evaluator with zero storage or network calls.

Provides a transparent score (0-100), pool-based entropy estimate in bits,
strength tier, pattern warnings, and actionable improvement suggestions.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import getpass
import math
import re
import sys
from typing import List

COMMON_WEAK_TOKENS = {
    "password",
    "pass",
    "admin",
    "qwerty",
    "letmein",
    "welcome",
    "123456",
    "12345678",
    "abc123",
    "iloveyou",
    "india123",
}


@dataclass
class PasswordReport:
    score: int
    tier: str
    entropy_bits: float
    feedback: List[str] = field(default_factory=list)


def _has_sequence(value: str, run_length: int = 4) -> bool:
    """Detect simple ascending or descending ASCII sequences like '1234' or 'abcd'."""
    lowered = value.lower()
    if len(lowered) < run_length:
        return False

    asc = 1
    desc = 1
    for i in range(1, len(lowered)):
        diff = ord(lowered[i]) - ord(lowered[i - 1])
        asc = asc + 1 if diff == 1 else 1
        desc = desc + 1 if diff == -1 else 1
        if asc >= run_length or desc >= run_length:
            return True
    return False


def evaluate_password(password: str) -> PasswordReport:
    """Evaluate password strength locally without storing or logging the value."""
    if not password:
        return PasswordReport(
            score=0,
            tier="Very Weak",
            entropy_bits=0.0,
            feedback=["Enter a password or passphrase to evaluate."],
        )

    score = 0
    feedback: List[str] = []

    length = len(password)
    if length >= 16:
        score += 35
    elif length >= 12:
        score += 28
    elif length >= 8:
        score += 16
        feedback.append("Use at least 12 characters (or a 3–4 word passphrase).")
    else:
        score += 6
        feedback.append("Password is too short — aim for 12 or more characters.")

    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

    pool_size = (
        (26 if has_lower else 0)
        + (26 if has_upper else 0)
        + (10 if has_digit else 0)
        + (32 if has_symbol else 0)
    )
    entropy_bits = round(length * math.log2(pool_size), 1) if pool_size > 0 else 0.0

    classes_present = sum([has_lower, has_upper, has_digit, has_symbol])
    score += classes_present * 12

    if not has_upper:
        feedback.append("Add uppercase letters to widen character variety.")
    if not has_lower:
        feedback.append("Add lowercase letters to widen character variety.")
    if not has_digit:
        feedback.append("Include numbers that do not form dates or sequences.")
    if not has_symbol:
        feedback.append("Include symbols or spaces (passphrases work great).")

    # Bonus for high pool entropy
    if entropy_bits >= 70:
        score += 17
    elif entropy_bits >= 50:
        score += 10

    lowered = password.lower()
    if any(token in lowered for token in COMMON_WEAK_TOKENS):
        score -= 30
        feedback.append("Avoid common dictionary words or predictable phrases like 'password' or 'qwerty'.")

    if re.search(r"(.)\1{2,}", password):
        score -= 15
        feedback.append("Avoid repeating the same character three or more times in a row.")

    if _has_sequence(password):
        score -= 15
        feedback.append("Avoid predictable keyboard or alphabetical sequences (e.g., '1234', 'abcd').")

    score = max(0, min(100, score))

    if score >= 80:
        tier = "Strong"
    elif score >= 60:
        tier = "Good"
    elif score >= 40:
        tier = "Fair"
    elif score >= 20:
        tier = "Weak"
    else:
        tier = "Very Weak"

    if not feedback and score >= 80:
        feedback.append("Solid structure — ensure this passphrase is unique to one account.")

    return PasswordReport(score=score, tier=tier, entropy_bits=entropy_bits, feedback=feedback)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate password strength locally without storing or sending input."
    )
    parser.add_argument(
        "--sample",
        type=str,
        default=None,
        help="Optional non-sensitive sample string for quick testing (prefer interactive mode for real checks).",
    )
    args = parser.parse_args(argv)

    secret = args.sample if args.sample is not None else getpass.getpass("Enter password to check (hidden): ")
    report = evaluate_password(secret)

    print(f"\nStrength : {report.tier} ({report.score}/100)")
    print(f"Entropy  : ~{report.entropy_bits} bits (character-pool estimate)")
    print("Feedback :")
    for tip in report.feedback:
        print(f"  - {tip}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
