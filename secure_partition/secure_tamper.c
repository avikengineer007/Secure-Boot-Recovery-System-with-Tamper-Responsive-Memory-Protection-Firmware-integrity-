/*
 * TrustZone Secure Processing Environment (SPE)
 * Isolates demo secrets in Secure SRAM & TAMP_BKPxR, handles tamper erasure.
 */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include "secure_api.h"

#ifdef __ARM_FEATURE_CMSE
#include <arm_cmse.h>
#define NSC_ENTRY __attribute__((cmse_nonsecure_entry))
#else
#define NSC_ENTRY
#endif

/* STM32L5 TAMP peripheral & Backup Registers (Secure alias) */
#define TAMP_BASE_S       0x50003400UL
#define TAMP_CR1          (*(volatile uint32_t *)(TAMP_BASE_S + 0x00))
#define TAMP_SR           (*(volatile uint32_t *)(TAMP_BASE_S + 0x2C))
#define TAMP_SCR          (*(volatile uint32_t *)(TAMP_BASE_S + 0x3C))
#define TAMP_BKP0R        (*(volatile uint32_t *)(TAMP_BASE_S + 0x100))
#define TAMP_BKP_COUNT    32U
#define TAMP_BKP_LOCK_REG 31U
#define TAMPER_LOCK_MAGIC 0xDEAD5EC0UL

/* Demo secret isolated in Secure SRAM (never exposed to NSPE) */
static volatile uint8_t s_demo_secret[32] = {
	0xA5, 0x5A, 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE,
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
	0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28
};
static volatile bool s_secret_intact = true;
static volatile uint32_t s_boot_counter = 0;

NSC_ENTRY sec_tamper_status_t sec_get_tamper_status(void)
{
	volatile uint32_t *bkp = &TAMP_BKP0R;
	if (bkp[TAMP_BKP_LOCK_REG] == TAMPER_LOCK_MAGIC) {
		return SEC_TAMPER_LATCHED_LOCKED;
	}
	if ((TAMP_SR & 0xFFU) != 0U) {
		return SEC_TAMPER_PIN_DETECTED;
	}
	return SEC_TAMPER_NONE;
}

NSC_ENTRY void sec_trigger_tamper_erase(void)
{
	/* 1. Zeroize Secure SRAM demo secret */
	for (size_t i = 0; i < sizeof(s_demo_secret); i++) {
		s_demo_secret[i] = 0U;
	}
	s_secret_intact = false;

	/* 2. Erase Backup Registers (TAMP_BKP0R..30R) and latch lock */
	volatile uint32_t *bkp = &TAMP_BKP0R;
	for (uint32_t i = 0; i < TAMP_BKP_LOCK_REG; i++) {
		bkp[i] = 0U;
	}
	bkp[TAMP_BKP_LOCK_REG] = TAMPER_LOCK_MAGIC;
	TAMP_SCR = 0xFFU;
}

NSC_ENTRY bool sec_is_secret_intact(void)
{
	return s_secret_intact && (sec_get_tamper_status() == SEC_TAMPER_NONE);
}

NSC_ENTRY void sec_clear_boot_counter(void)
{
	s_boot_counter = 0U;
}
