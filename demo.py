"""Interactive/Automated Demo of Secure Boot Recovery & Tamper Protection."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))

from secure_boot_sim import (
    SecureBootDevice,
    generate_ecdsa_p256_keypair,
    sign_image,
)


def main():
    priv, pub = generate_ecdsa_p256_keypair()
    golden = sign_image(priv, b"GOLDEN_V1", version=1, security_counter=1, confirmed=True)
    app_v1 = sign_image(priv, b"APP_V1", version=1, security_counter=1, confirmed=True)
    dev = SecureBootDevice(pub_key=pub, slot0=app_v1, golden=golden)

    print("1. Normal Signed Boot:", dev.boot().value)
    dev.slot1 = sign_image(priv, b"APP_V2", version=2, security_counter=2)
    print("2. A/B Update & Confirm:", dev.boot().value)
    dev.slot0.payload = b"CORRUPTED"
    print("3. Corrupted Slot 0 -> Recovery:", dev.boot().value)
    dev.trigger_tamper("DEMO_BUTTON")
    print("4. Tamper Triggered -> Boot:", dev.boot().value, "| Secrets intact:", dev.secrets_intact)


if __name__ == "__main__":
    main()
