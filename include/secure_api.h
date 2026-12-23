#ifndef SECURE_API_H
#define SECURE_API_H

#include <stdint.h>
#include <stdbool.h>

/**
 * @brief Tamper status codes returned by the Secure Processing Environment (SPE).
 */
typedef enum {
	SEC_TAMPER_NONE = 0,
	SEC_TAMPER_PIN_DETECTED = 1,
	SEC_TAMPER_LATCHED_LOCKED = 2
} sec_tamper_status_t;

/**
 * @brief Check if a tamper event has been detected or latched in TAMP_SR / BKP.
 * @return Current tamper status.
 */
sec_tamper_status_t sec_get_tamper_status(void);

/**
 * @brief Erase demo secrets in Secure SRAM and Backup Registers (TAMP_BKPxR),
 *        latch the tamper state, and lock secret access.
 */
void sec_trigger_tamper_erase(void);

/**
 * @brief Check whether demo secrets are still provisioned (not erased).
 *        Never returns the raw secret value to Non-Secure code.
 * @return true if provisioned and intact, false if erased/locked.
 */
bool sec_is_secret_intact(void);

/**
 * @brief Clear the persistent boot-loop counter after successful health checks.
 */
void sec_clear_boot_counter(void);

#endif /* SECURE_API_H */
