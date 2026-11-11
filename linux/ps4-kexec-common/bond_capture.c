#include "bond_capture.h"
#include "bond_signatures.h"
#include "string.h"

#define BOND_SLOT_COUNT 32u
#define BOND_RECORD_SIZE 1000u
#define BOND_FIRST_REGISTRY_KEY 0x12010100u
#define BOND_REGISTRY_KEY_STEP 0x10000u

#define BOND_FILE_NAME "bt_bonds.bin"
#define BOND_FILE_MODE 0100600

#define KERNEL_BASE_MIN 0xffffffff80000000ull
#define KERNEL_BASE_MAX 0xffffffffdd000000ull
#define KERNEL_BASE_ALIGNMENT 0x4000u

#define CPIO_MAGIC "070701"
#define CPIO_HEADER_SIZE 110
#define CPIO_TRAILER_NAME "TRAILER!!!"

#define COPYIN_PATCHED_OFFSET 13
#define COPYIN_PATCHED_BYTE 0xeb

enum cpio_field {
    CPIO_INODE,
    CPIO_MODE,
    CPIO_UID,
    CPIO_GID,
    CPIO_LINK_COUNT,
    CPIO_MTIME,
    CPIO_FILE_SIZE,
    CPIO_DEV_MAJOR,
    CPIO_DEV_MINOR,
    CPIO_RDEV_MAJOR,
    CPIO_RDEV_MINOR,
    CPIO_NAME_SIZE,
    CPIO_CHECKSUM,
    CPIO_FIELD_COUNT,
};

struct bond_slot {
    u32 registry_key;
    u32 read_status;
    u8 record[BOND_RECORD_SIZE];
};

struct bond_capture {
    u8 magic[8];
    u32 version;
    u32 firmware;
    u32 slot_count;
    u32 record_size;
    u32 successful_reads;
    u32 reserved;
    struct bond_slot slots[BOND_SLOT_COUNT];
};

_Static_assert(sizeof(struct bond_slot) == 1008, "slot size");
_Static_assert(sizeof(struct bond_capture) == 32288, "capture size");

typedef int (*registry_get_binary_fn)(u32 key, void *buffer, size_t size);

static void write_hex8(u8 *out, u32 value)
{
    const char digits[] = "0123456789abcdef";
    for (int i = 7; i >= 0; i--) {
        out[i] = digits[value & 15];
        value >>= 4;
    }
}

static size_t cpio_write_header(u8 *out, const char *name, u32 mode, u32 file_size)
{
    size_t name_size = strlen(name) + 1;
    u32 fields[CPIO_FIELD_COUNT] = {
        [CPIO_MODE] = mode,
        [CPIO_LINK_COUNT] = 1,
        [CPIO_FILE_SIZE] = file_size,
        [CPIO_NAME_SIZE] = (u32)name_size,
    };

    memcpy(out, CPIO_MAGIC, 6);
    for (u32 i = 0; i < CPIO_FIELD_COUNT; i++)
        write_hex8(out + 6 + i * 8, fields[i]);
    memcpy(out + CPIO_HEADER_SIZE, name, name_size);

    size_t written = CPIO_HEADER_SIZE + name_size;
    while (written & 3)
        out[written++] = 0;
    return written;
}

static const struct bond_firmware *find_firmware(u16 firmware)
{
    u32 count = sizeof(bond_firmwares) / sizeof(bond_firmwares[0]);
    for (u32 i = 0; i < count; i++)
        if (bond_firmwares[i].firmware == firmware)
            return &bond_firmwares[i];
    return NULL;
}

static int arguments_valid(const u8 *out, size_t capacity, uintptr_t kernel_base)
{
    if (!out || capacity < BOND_ARCHIVE_MAX)
        return 0;
    if ((uintptr_t)out & 3)
        return 0;
    if (kernel_base & (KERNEL_BASE_ALIGNMENT - 1))
        return 0;
    return kernel_base >= KERNEL_BASE_MIN && kernel_base <= KERNEL_BASE_MAX;
}

static int byte_matches(u32 signature, u32 index, u8 actual, u8 expected)
{
    if (actual == expected)
        return 1;
    return signature == SIGNATURE_COPYIN && index == COPYIN_PATCHED_OFFSET &&
           actual == COPYIN_PATCHED_BYTE;
}

static int kernel_matches_signatures(const struct bond_firmware *firmware, uintptr_t kernel_base)
{
    for (u32 i = 0; i < SIGNATURE_COUNT; i++) {
        const struct kernel_signature *signature = &firmware->signatures[i];
        volatile const u8 *code = (const void *)(kernel_base + signature->offset);
        for (u32 j = 0; j < sizeof(signature->bytes); j++)
            if (!byte_matches(i, j, code[j], signature->bytes[j]))
                return 0;
    }
    return 1;
}

static void capture_init(struct bond_capture *capture, u16 firmware)
{
    memset(capture, 0, sizeof(*capture));
    memcpy(capture->magic, "BONDREC1", 8);
    capture->version = 1;
    capture->firmware = firmware;
    capture->slot_count = BOND_SLOT_COUNT;
    capture->record_size = BOND_RECORD_SIZE;
}

static void capture_read_slots(struct bond_capture *capture, const struct bond_firmware *firmware,
                               uintptr_t kernel_base)
{
    registry_get_binary_fn registry_get_binary =
        (void *)(kernel_base + firmware->signatures[SIGNATURE_REGISTRY_GET_BINARY].offset);

    for (u32 i = 0; i < BOND_SLOT_COUNT; i++) {
        struct bond_slot *slot = &capture->slots[i];
        slot->registry_key = BOND_FIRST_REGISTRY_KEY + i * BOND_REGISTRY_KEY_STEP;
        slot->read_status = (u32)registry_get_binary(slot->registry_key, slot->record,
                                                     BOND_RECORD_SIZE);
        if (slot->read_status)
            memset(slot->record, 0, BOND_RECORD_SIZE);
        else
            capture->successful_reads++;
    }
}

size_t bond_append(void *destination, size_t capacity, u16 firmware, uintptr_t kernel_base)
{
    u8 *out = destination;
    const struct bond_firmware *known = find_firmware(firmware);

    if (!known || !arguments_valid(out, capacity, kernel_base))
        return 0;
    if (!kernel_matches_signatures(known, kernel_base))
        return 0;

    size_t offset = cpio_write_header(out, BOND_FILE_NAME, BOND_FILE_MODE,
                                      sizeof(struct bond_capture));
    struct bond_capture *capture = (void *)(out + offset);
    capture_init(capture, firmware);
    capture_read_slots(capture, known, kernel_base);

    if (!capture->successful_reads) {
        memset(out, 0, offset + sizeof(*capture));
        return 0;
    }

    offset += sizeof(*capture);
    offset += cpio_write_header(out + offset, CPIO_TRAILER_NAME, 0, 0);
    return offset;
}

size_t bond_reserve_size(u16 firmware)
{
    return find_firmware(firmware) ? BOND_ARCHIVE_MAX + BOND_ALIGNMENT_PADDING_MAX : 0;
}

size_t bond_append_to_initramfs(void *initramfs, size_t used, u16 firmware, uintptr_t kernel_base)
{
    u8 *end = (u8 *)initramfs + used;
    size_t padding = (4u - ((uintptr_t)end & 3u)) & 3u;
    size_t bond_size = bond_append(end + padding, BOND_ARCHIVE_MAX, firmware, kernel_base);

    if (!bond_size)
        return used;
    memset(end, 0, padding);
    return used + padding + bond_size;
}
