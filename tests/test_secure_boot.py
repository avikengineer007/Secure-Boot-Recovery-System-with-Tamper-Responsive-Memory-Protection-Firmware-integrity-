import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

from secure_boot_sim import (
    BootDecision,
    SecureBootDevice,
    generate_ecdsa_p256_keypair,
    sign_image,
)


class TestSecureBootRecovery(unittest.TestCase):
    def setUp(self):
        self.priv, self.pub = generate_ecdsa_p256_keypair()
        self.wrong_priv, _ = generate_ecdsa_p256_keypair()
        self.golden = sign_image(self.priv, b"GOLDEN_FW_V1", version=1, security_counter=1, confirmed=True)
        self.app_v1 = sign_image(self.priv, b"APP_FW_V1", version=1, security_counter=1, confirmed=True)
        self.dev = SecureBootDevice(pub_key=self.pub, slot0=self.app_v1, golden=self.golden)

    def test_01_valid_signed_boot(self):
        self.assertEqual(self.dev.boot(), BootDecision.NORMAL_BOOT)
        self.assertTrue(self.dev.secrets_intact)

    def test_02_flipped_bit_triggers_golden_recovery(self):
        bad_payload = bytearray(self.app_v1.payload)
        bad_payload[0] ^= 0x01
        self.dev.slot0.payload = bytes(bad_payload)
        self.assertEqual(self.dev.boot(), BootDecision.GOLDEN_RECOVERY)
        self.assertIn("SLOT0_INVALID_SIGNATURE", self.dev.audit_log)

    def test_03_wrong_key_rejected(self):
        bad_img = sign_image(self.wrong_priv, b"EVIL_FW", version=2, security_counter=2)
        self.dev.slot1 = bad_img
        # Slot 1 rejected, falls back to valid Slot 0
        self.assertEqual(self.dev.boot(), BootDecision.NORMAL_BOOT)
        self.assertIn("SLOT1_INVALID_SIGNATURE", self.dev.audit_log)

    def test_04_anti_rollback_older_version_rejected(self):
        app_v2 = sign_image(self.priv, b"APP_FW_V2", version=2, security_counter=5)
        self.dev.slot1 = app_v2
        self.assertEqual(self.dev.boot(), BootDecision.SWAP_AB)
        self.assertEqual(self.dev.min_security_counter, 5)

        older_img = sign_image(self.priv, b"APP_FW_OLD", version=1, security_counter=2)
        self.dev.slot1 = older_img
        self.assertEqual(self.dev.boot(), BootDecision.NORMAL_BOOT)
        self.assertTrue(any("ROLLBACK_REJECTED" in e for e in self.dev.audit_log))

    def test_05_truncated_update_rejected(self):
        trunc = sign_image(self.priv, b"APP_FW_V2", version=2, security_counter=2)
        trunc.truncated = True
        self.dev.slot1 = trunc
        self.assertEqual(self.dev.boot(), BootDecision.NORMAL_BOOT)
        self.assertIn("SLOT1_TRUNCATED_IMAGE", self.dev.audit_log)

    def test_06_power_cut_during_swap_survives(self):
        app_v2 = sign_image(self.priv, b"APP_FW_V2", version=2, security_counter=2)
        self.dev.slot1 = app_v2
        self.dev.boot(power_cut_during_swap=True)
        self.assertTrue(self.dev.swap_in_progress)
        # Reboot after power restored
        self.assertEqual(self.dev.boot(), BootDecision.SWAP_AB)
        self.assertFalse(self.dev.swap_in_progress)

    def test_07_hanging_app_reverts_and_boot_loop_triggers_golden(self):
        app_v2 = sign_image(self.priv, b"HANGING_V2", version=2, security_counter=2)
        self.dev.slot1 = app_v2
        self.assertEqual(self.dev.boot(app_healthy=False), BootDecision.REVERT_AB)
        # Simulate repeated boot hangs reaching max_boot_attempts (3)
        for _ in range(2):
            self.dev.boot(app_healthy=False)
        self.assertEqual(self.dev.boot(app_healthy=True), BootDecision.GOLDEN_RECOVERY)

    def test_08_serial_recovery_accepts_only_signed(self):
        self.dev.slot0 = None
        self.dev.golden = None
        self.assertEqual(self.dev.boot(), BootDecision.SERIAL_RECOVERY)
        bad_img = sign_image(self.wrong_priv, b"BAD_SERIAL", version=3, security_counter=3)
        self.assertFalse(self.dev.serial_recovery_upload(bad_img))
        good_img = sign_image(self.priv, b"GOOD_SERIAL", version=3, security_counter=3)
        self.assertTrue(self.dev.serial_recovery_upload(good_img))
        self.assertEqual(self.dev.boot(), BootDecision.NORMAL_BOOT)

    def test_09_tamper_erases_secrets_and_locks(self):
        self.dev.trigger_tamper("RUNTIME_PIN")
        self.assertFalse(self.dev.secrets_intact)
        self.assertEqual(self.dev.boot(), BootDecision.TAMPER_LOCK)
        self.assertIn("SECRETS_ERASED", self.dev.audit_log)


if __name__ == "__main__":
    unittest.main(verbosity=2)
