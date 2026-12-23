#ifndef AUDIT_LOG_H
#define AUDIT_LOG_H

#include <stdint.h>

typedef enum {
	AUDIT_EVT_BOOT_OK = 0,
	AUDIT_EVT_VERIFY_OK,
	AUDIT_EVT_VERIFY_FAIL,
	AUDIT_EVT_IMG_CONFIRMED,
	AUDIT_EVT_GOLDEN_RECOVERY,
	AUDIT_EVT_SERIAL_RECOVERY,
	AUDIT_EVT_TAMPER_DETECTED,
	AUDIT_EVT_TAMPER_LOCKED,
	AUDIT_EVT_WDT_ARMED
} audit_event_t;

/**
 * @brief Log a security/boot event to UART console without leaking key material.
 */
void audit_log_event(audit_event_t evt, uint32_t detail);

#endif /* AUDIT_LOG_H */
