#include <stdint.h>

volatile uint32_t *const alias_target = (volatile uint32_t *)(uintptr_t)0x40002000;
