# Password Strength Checker

A local, privacy-respecting Python 3 CLI utility that evaluates password structure without storing, logging, or transmitting input.

## What It Checks

- Length & character-pool diversity (lowercase, uppercase, digits, symbols)
- Estimated pool entropy in bits
- Common weak tokens (e.g. `password`, `qwerty`, `123456`)
- Repeated characters and sequential runs (`abcd`, `1234`)
- Clear 0–100 score, strength tier, and practical account-hygiene tips

## Usage

```bash
# Interactive hidden input (recommended)
python checker.py

# Quick check with a synthetic sample string
python checker.py --sample "Cedar!Orbit_94#Maple"

# Run unit tests
python -m unittest test_checker.py -v
```
