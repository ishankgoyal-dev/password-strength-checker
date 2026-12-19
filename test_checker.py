"""Unit tests for the local Password Strength Checker."""

import unittest

from checker import evaluate_password


class TestPasswordChecker(unittest.TestCase):
    def test_empty_password(self) -> None:
        report = evaluate_password("")
        self.assertEqual(report.score, 0)
        self.assertEqual(report.tier, "Very Weak")

    def test_common_weak_password(self) -> None:
        report = evaluate_password("Password1234!")
        self.assertLess(report.score, 60)
        self.assertTrue(any("common" in tip.lower() or "sequence" in tip.lower() for tip in report.feedback))

    def test_repeated_characters_penalized(self) -> None:
        clean = evaluate_password("K9#mP2xL7!vQ")
        repeated = evaluate_password("K9#mP2xAAAA!")
        self.assertGreater(clean.score, repeated.score)

    def test_strong_unique_passphrase(self) -> None:
        report = evaluate_password("Cedar!Orbit_94#Maple")
        self.assertEqual(report.tier, "Strong")
        self.assertGreaterEqual(report.score, 80)
        self.assertGreater(report.entropy_bits, 70)


if __name__ == "__main__":
    unittest.main()
