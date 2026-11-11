#ifndef BOND_CAPTURE_H
#define BOND_CAPTURE_H

#include "types.h"

#define BOND_ARCHIVE_MAX 32768u
#define BOND_ALIGNMENT_PADDING_MAX 3u

size_t bond_append(void *destination, size_t capacity, u16 firmware, uintptr_t kernel_base);
size_t bond_reserve_size(u16 firmware);
size_t bond_append_to_initramfs(void *initramfs, size_t used, u16 firmware, uintptr_t kernel_base);

#endif
