"""Crypto-node target detection tests."""

import unittest
from pathlib import Path

from vos.agents.crypto_target import detect_crypto_target, is_crypto_target
from vos.god_mode import _engagement_ecosystem

FIRO = Path.home() / ".vos" / "repositories" / "firo"
FLASK_FIXTURE = Path("/tmp/user/1000/vos-e2e/target-app")


class _State:
    def __init__(self, recon):
        self.metadata = {"recon": recon}


class TestCryptoDetection(unittest.TestCase):
    @unittest.skipUnless(FIRO.is_dir(), "firo clone not present")
    def test_firo_detected(self):
        info = detect_crypto_target(FIRO)
        self.assertTrue(info["is_crypto"])
        self.assertEqual(info["family"], "firo")
        self.assertGreaterEqual(len(info["evidence"]), 2)
        surfaces = info["surfaces"]
        for expected in ("rpc", "wallet", "serialization"):
            self.assertIn(expected, surfaces)

    def test_flask_fixture_not_crypto(self):
        if not FLASK_FIXTURE.is_dir():
            self.skipTest("fixture absent")
        self.assertFalse(is_crypto_target(FLASK_FIXTURE))

    def test_missing_path_is_graceful(self):
        info = detect_crypto_target("/definitely/not/here")
        self.assertFalse(info["is_crypto"])
        self.assertEqual(info["surfaces"], [])

    def test_is_crypto_target_bool(self):
        if not FIRO.is_dir():
            self.skipTest("firo clone not present")
        self.assertTrue(is_crypto_target(FIRO))


class TestEcosystemRouting(unittest.TestCase):
    def test_solana_wins_over_crypto(self):
        state = _State({"is_solana": True, "is_crypto": True})
        self.assertEqual(_engagement_ecosystem(state), "solana")

    def test_crypto_ecosystem(self):
        state = _State({"is_crypto": True, "family": "firo"})
        self.assertEqual(_engagement_ecosystem(state), "crypto")

    def test_generic_default(self):
        import types
        self.assertEqual(_engagement_ecosystem(_State({})), "generic")
        self.assertEqual(
            _engagement_ecosystem(types.SimpleNamespace(metadata={})), "generic"
        )


if __name__ == "__main__":
    unittest.main()
