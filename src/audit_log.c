#include "audit_log.h"
#include <zephyr/logging/log.h>

LOG_MODULE_REGISTER(audit_log, LOG_LEVEL_INF);

static const char *event_name(audit_event_t evt)
{
	switch (evt) {
	case AUDIT_EVT_BOOT_OK:         return "BOOT_OK";
	case AUDIT_EVT_VERIFY_OK:       return "VERIFY_OK";
	case AUDIT_EVT_VERIFY_FAIL:     return "VERIFY_FAIL";
	case AUDIT_EVT_IMG_CONFIRMED:   return "IMG_CONFIRMED";
	case AUDIT_EVT_GOLDEN_RECOVERY: return "GOLDEN_RECOVERY";
	case AUDIT_EVT_SERIAL_RECOVERY: return "SERIAL_RECOVERY";
	case AUDIT_EVT_TAMPER_DETECTED: return "TAMPER_DETECTED";
	case AUDIT_EVT_TAMPER_LOCKED:   return "TAMPER_LOCKED";
	case AUDIT_EVT_WDT_ARMED:       return "WDT_ARMED";
	default:                        return "UNKNOWN";
	}
}

void audit_log_event(audit_event_t evt, uint32_t detail)
{
	/* Never log raw keys, secrets, or private material. */
	LOG_INF("[AUDIT] event=%s detail=0x%08x", event_name(evt), detail);
}
