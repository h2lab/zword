#include <stdint.h>

#define PORT ((uintptr_t)0x40002000)

uint32_t alias_read32(void) { return *(volatile uint32_t *)PORT; }
void alias_write16(uint16_t value) { *(volatile uint16_t *)PORT = value; }
uint8_t alias_read8(void) { return *(volatile uint8_t *)PORT; }

/* Defined in another translation unit: the load cannot be folded by the C compiler. */
extern volatile uint32_t *const alias_target;
uint32_t alias_indirect_known(void) { return *alias_target; }
uint32_t alias_indirect_unknown(volatile uint32_t *p) { return *p; }

#define DEMO_MODE_SHIFT 4u
#define DEMO_MODE_MASK 3u
#define DEMO_ENABLE 1u

void alias_macro_write(void) {
    *(volatile uint16_t *)PORT = (DEMO_MODE_MASK << DEMO_MODE_SHIFT) | DEMO_ENABLE;
}
uint32_t alias_macro_read(void) {
    return (*(volatile uint32_t *)PORT >> DEMO_MODE_SHIFT) & DEMO_MODE_MASK;
}
