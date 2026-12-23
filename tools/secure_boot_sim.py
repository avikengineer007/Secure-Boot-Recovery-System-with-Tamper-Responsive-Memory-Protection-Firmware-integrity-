"""
Host-side Secure Boot & Tamper-Responsive Memory Protection Simulator.
Implements real ECDSA P-256 + SHA-256 signing/verification, A/B swap/revert,
anti-rollback security counter, golden recovery, serial recovery, and tamper lock.
"""
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import struct
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


class BootDecision(Enum):
    NORMAL_BOOT = "NORMAL_BOOT"
    SWAP_AB = "SWAP_AB"
    REVERT_AB = "REVERT_AB"
    GOLDEN_RECOVERY = "GOLDEN_RECOVERY"
    SERIAL_RECOVERY = "SERIAL_RECOVERY"
    TAMPER_LOCK = "TAMPER_LOCK"


@dataclass
class SignedImage:
    payload: bytes
    version: int
    security_counter: int
    signature: bytes
    confirmed: bool = False
    truncated: bool = False


def generate_ecdsa_p256_keypair():
    priv = ec.generate_private_key(ec.SECP256R1())
    return priv, priv.public_key()


def _image_digest_input(payload: bytes, version: int, security_counter: int) -> bytes:
    header = struct.pack("<II", version, security_counter)
    return header + payload


def sign_image(
    priv_key: ec.EllipticCurvePrivateKey,
    payload: bytes,
    version: int,
    security_counter: int,
    confirmed: bool = False,
) -> SignedImage:
    data = _image_digest_input(payload, version, security_counter)
    sig = priv_key.sign(data, ec.ECDSA(hashes.SHA256()))
    return SignedImage(
        payload=payload,
        version=version,
        security_counter=security_counter,
        signature=sig,
        confirmed=confirmed,
    )


def verify_image(
    pub_key: ec.EllipticCurvePublicKey,
    img: Optional[SignedImage],
    min_security_counter: int,
) -> tuple[bool, str]:
    if img is None:
        return False, "EMPTY_SLOT"
    if img.truncated:
        return False, "TRUNCATED_IMAGE"
    if img.security_counter < min_security_counter:
        return False, f"ROLLBACK_REJECTED (img={img.security_counter} < min={min_security_counter})"
    data = _image_digest_input(img.payload, img.version, img.security_counter)
    try:
        pub_key.verify(img.signature, data, ec.ECDSA(hashes.SHA256()))
        return True, "VERIFY_OK"
    except InvalidSignature:
        return False, "INVALID_SIGNATURE"


@dataclass
class SecureBootDevice:
    pub_key: ec.EllipticCurvePublicKey
    slot0: Optional[SignedImage] = None
    slot1: Optional[SignedImage] = None
    golden: Optional[SignedImage] = None
    min_security_counter: int = 1
    boot_counter: int = 0
    max_boot_attempts: int = 3
    tamper_latched: bool = False
    secrets_intact: bool = True
    swap_in_progress: bool = False
    audit_log: list[str] = field(default_factory=list)

    def log(self, msg: str):
        self.audit_log.append(msg)

    def trigger_tamper(self, reason: str = "PIN_TRIGGER"):
        self.tamper_latched = True
        self.secrets_intact = False
        self.log(f"TAMPER_DETECTED:{reason}")
        self.log("SECRETS_ERASED")
        self.log("TAMPER_LOCKED")

    def boot(self, app_healthy: bool = True, power_cut_during_swap: bool = False) -> BootDecision:
        if self.tamper_latched:
            self.secrets_intact = False
            self.log("BOOT_BLOCKED:TAMPER_LOCKED")
            return BootDecision.TAMPER_LOCK

        # Resume interrupted swap after power loss
        if self.swap_in_progress:
            self.log("RESUME_INTERRUPTED_SWAP")
            self.swap_in_progress = False

        if self.boot_counter >= self.max_boot_attempts:
            self.log("BOOT_LOOP_LIMIT_REACHED")
            return self._try_golden_or_serial()

        # Check Slot 1 (pending A/B update)
        if self.slot1 is not None:
            ok1, reason1 = verify_image(self.pub_key, self.slot1, self.min_security_counter)
            self.log(f"SLOT1_{reason1}")
            if ok1:
                if power_cut_during_swap:
                    self.swap_in_progress = True
                    self.log("POWER_CUT_DURING_SWAP")
                    return BootDecision.SWAP_AB
                old_slot0 = self.slot0
                self.slot0 = self.slot1
                self.slot1 = old_slot0
                self.boot_counter += 1
                if app_healthy:
                    self.slot0.confirmed = True
                    self.min_security_counter = max(self.min_security_counter, self.slot0.security_counter)
                    self.boot_counter = 0
                    self.log("IMG_CONFIRMED")
                    return BootDecision.SWAP_AB
                else:
                    # Unconfirmed -> revert on next boot
                    self.log("APP_HANG_WDT_RESET")
                    self.slot0, self.slot1 = self.slot1, None
                    self.log("REVERT_TO_SLOT0")
                    return BootDecision.REVERT_AB

        # Check Slot 0
        ok0, reason0 = verify_image(self.pub_key, self.slot0, self.min_security_counter)
        self.log(f"SLOT0_{reason0}")
        if ok0:
            self.boot_counter += 1
            if app_healthy:
                self.boot_counter = 0
                self.min_security_counter = max(self.min_security_counter, self.slot0.security_counter)
                self.log("BOOT_OK")
                return BootDecision.NORMAL_BOOT
            else:
                self.log("APP_HANG_WDT_RESET")
                return BootDecision.NORMAL_BOOT

        return self._try_golden_or_serial()

    def _try_golden_or_serial(self) -> BootDecision:
        ok_g, reason_g = verify_image(self.pub_key, self.golden, 0)
        self.log(f"GOLDEN_{reason_g}")
        if ok_g:
            self.slot0 = self.golden
            self.boot_counter = 0
            self.log("GOLDEN_RECOVERY_OK")
            return BootDecision.GOLDEN_RECOVERY
        self.log("SERIAL_RECOVERY_MODE")
        return BootDecision.SERIAL_RECOVERY

    def serial_recovery_upload(self, img: SignedImage) -> bool:
        ok, reason = verify_image(self.pub_key, img, self.min_security_counter)
        self.log(f"SERIAL_UPLOAD_{reason}")
        if ok:
            self.slot0 = img
            self.boot_counter = 0
            return True
        return False
