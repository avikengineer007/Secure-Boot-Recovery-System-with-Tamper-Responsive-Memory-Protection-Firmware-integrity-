#include <zephyr/kernel.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/watchdog.h>
#include <zephyr/dfu/mcuboot.h>
#include "secure_api.h"
#include "audit_log.h"

extern bool health_check_run(void);
extern int tamper_ns_init(void);
extern bool tamper_ns_poll_and_handle(void);

static const struct gpio_dt_spec led_ok = GPIO_DT_SPEC_GET(DT_ALIAS(led_ok), gpios);
static const struct gpio_dt_spec led_err = GPIO_DT_SPEC_GET(DT_ALIAS(led_err), gpios);

static void enter_locked_state(void)
{
	if (gpio_is_ready_dt(&led_ok)) {
		gpio_pin_set_dt(&led_ok, 0);
	}
	if (gpio_is_ready_dt(&led_err)) {
		gpio_pin_set_dt(&led_err, 1);
	}
	while (1) {
		k_sleep(K_SECONDS(1));
	}
}

int main(void)
{
	audit_log_event(AUDIT_EVT_BOOT_OK, 0);

	if (gpio_is_ready_dt(&led_ok)) {
		gpio_pin_configure_dt(&led_ok, GPIO_OUTPUT_INACTIVE);
	}
	if (gpio_is_ready_dt(&led_err)) {
		gpio_pin_configure_dt(&led_err, GPIO_OUTPUT_INACTIVE);
	}

	/* 1. Check post-reset tamper status in SPE */
	if (sec_get_tamper_status() != SEC_TAMPER_NONE) {
		sec_trigger_tamper_erase();
		audit_log_event(AUDIT_EVT_TAMPER_LOCKED, 1);
		enter_locked_state();
	}

	/* 2. Arm Independent Watchdog (IWDG) */
	const struct device *wdt = DEVICE_DT_GET(DT_NODELABEL(iwdg));
	int wdt_channel_id = -1;
	if (device_is_ready(wdt)) {
		struct wdt_timeout_cfg wdt_config = {
			.flags = WDT_FLAG_RESET_SOC,
			.window.min = 0U,
			.window.max = 5000U, /* 5s timeout */
		};
		wdt_channel_id = wdt_install_timeout(wdt, &wdt_config);
		if (wdt_channel_id >= 0) {
			wdt_setup(wdt, WDT_OPT_PAUSE_HALTED_BY_DBG);
			audit_log_event(AUDIT_EVT_WDT_ARMED, 5000);
		}
	}

	/* 3. Run health checks and confirm A/B image */
	if (health_check_run()) {
		if (!boot_is_img_confirmed()) {
			if (boot_write_img_confirmed() == 0) {
				audit_log_event(AUDIT_EVT_IMG_CONFIRMED, 0);
			}
		}
		sec_clear_boot_counter();
		if (gpio_is_ready_dt(&led_ok)) {
			gpio_pin_set_dt(&led_ok, 1);
		}
	} else {
		/* Do not confirm; let IWDG reset and MCUboot revert */
		while (1) {
			k_sleep(K_MSEC(100));
		}
	}

	tamper_ns_init();

	/* 4. Main loop: feed watchdog & monitor tamper */
	while (1) {
		if (tamper_ns_poll_and_handle()) {
			enter_locked_state();
		}
		if (wdt_channel_id >= 0) {
			wdt_feed(wdt, wdt_channel_id);
		}
		k_sleep(K_MSEC(500));
	}
	return 0;
}
