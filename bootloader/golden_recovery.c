/*
 * MCUboot Golden Recovery & Boot-Loop Guard Hook
 * Invoked when Slot 0 / Slot 1 fail verification or boot-loop limit is reached.
 */
#include <stdint.h>
#include <stdbool.h>

#define MAX_BOOT_ATTEMPTS 3U

typedef enum {
	BOOT_DECISION_NORMAL = 0,
	BOOT_DECISION_SWAP_AB,
	BOOT_DECISION_GOLDEN_RECOVERY,
	BOOT_DECISION_SERIAL_RECOVERY,
	BOOT_DECISION_TAMPER_LOCK
} boot_decision_t;

/**
 * @brief Decide boot action based on tamper state, boot counter, and slot validity.
 */
boot_decision_t mcuboot_evaluate_recovery(bool tamper_latched,
					    uint32_t boot_count,
					    bool slot0_valid,
					    bool slot1_valid,
					    bool golden_valid)
{
	if (tamper_latched) {
		return BOOT_DECISION_TAMPER_LOCK;
	}
	if (boot_count >= MAX_BOOT_ATTEMPTS) {
		return golden_valid ? BOOT_DECISION_GOLDEN_RECOVERY : BOOT_DECISION_SERIAL_RECOVERY;
	}
	if (slot1_valid) {
		return BOOT_DECISION_SWAP_AB;
	}
	if (slot0_valid) {
		return BOOT_DECISION_NORMAL;
	}
	return golden_valid ? BOOT_DECISION_GOLDEN_RECOVERY : BOOT_DECISION_SERIAL_RECOVERY;
}
