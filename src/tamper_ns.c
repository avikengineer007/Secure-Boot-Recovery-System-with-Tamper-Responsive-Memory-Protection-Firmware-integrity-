#include "secure_api.h"
#include "audit_log.h"
#include <zephyr/kernel.h>
#include <zephyr/drivers/gpio.h>

static const struct gpio_dt_spec tamper_btn = GPIO_DT_SPEC_GET(DT_ALIAS(tamper_pin), gpios);
static volatile bool tamper_irq_flag = false;

static void tamper_gpio_cb(const struct device *dev, struct gpio_callback *cb, uint32_t pins)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(cb);
	ARG_UNUSED(pins);
	tamper_irq_flag = true;
}

static struct gpio_callback tamper_cb_data;

int tamper_ns_init(void)
{
	if (!gpio_is_ready_dt(&tamper_btn)) {
		return -ENODEV;
	}
	int ret = gpio_pin_configure_dt(&tamper_btn, GPIO_INPUT);
	if (ret < 0) {
		return ret;
	}
	ret = gpio_pin_interrupt_configure_dt(&tamper_btn, GPIO_INT_EDGE_TO_ACTIVE);
	if (ret < 0) {
		return ret;
	}
	gpio_init_callback(&tamper_cb_data, tamper_gpio_cb, BIT(tamper_btn.pin));
	gpio_add_callback(tamper_btn.port, &tamper_cb_data);
	return 0;
}

bool tamper_ns_poll_and_handle(void)
{
	if (tamper_irq_flag || sec_get_tamper_status() != SEC_TAMPER_NONE) {
		sec_trigger_tamper_erase();
		audit_log_event(AUDIT_EVT_TAMPER_DETECTED, 1);
		audit_log_event(AUDIT_EVT_TAMPER_LOCKED, 0);
		return true;
	}
	return false;
}
