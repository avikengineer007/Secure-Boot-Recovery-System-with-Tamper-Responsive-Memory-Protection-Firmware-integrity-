# Secure Boot Recovery System with Tamper-Responsive Memory Protection

**Target Hardware**: STM32 Nucleo-L552ZE-Q (`nucleo_l552ze_q`)  
**Stack**: C, Zephyr RTOS, MCUboot, `imgtool`, Arm TrustZone-M, Python 3.12

## Features
1. **ECDSA P-256 + SHA-256** image verification before execution.
2. **A/B Update & Self-Confirm/Revert** via MCUboot (`slot0_partition` / `slot1_partition` / `scratch_partition`).
3. **Golden Recovery & UART Serial Recovery** fallback when both slots fail or boot-loop limit is reached.
4. **Independent Watchdog (`IWDG`)** hang recovery.
5. **Anti-Rollback** via monotonic security counter.
6. **TrustZone Isolation & Tamper Response**: Demo secrets isolated in Secure SRAM and `TAMP_BKPxR`; erased on tamper trigger (runtime or post-reset).

## Safety & Option Bytes
- **No option bytes (`TZEN`, `SECWM`, `WRP`, `RDP`) are modified automatically.**
- **Never set `RDP Level 2`** (irreversible).
- Private keys (`keys/*.pem`) are excluded via `.gitignore`.

## Limitations
- **Power-off tampering**: `TAMP` detection while `VDD` is off requires `VBAT` to remain powered (e.g., coin cell/supercap).
- **Physical attacks not covered**: Side-channel analysis (DPA/SPA), laser/voltage fault injection, and invasive decapping.

## Verification Status
- **Host-side simulator & fault-injection suite** (`tests/test_secure_boot.py`): **Tested & Passing** (real ECDSA P-256 + SHA-256).
- **On-target STM32 Nucleo-L552ZE-Q firmware**: **Untested on hardware** in this environment (`west` / Zephyr SDK / physical board not present).

## Running Host Tests & Demo
```powershell
python -m unittest discover -s tests -v
python demo.py
```
