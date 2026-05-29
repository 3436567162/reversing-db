from __future__ import annotations

ROOM_RECORDS = [
    """Ward I - Bed 03
1949-07-14 02:11
Patient found sleepwalking with both hands bloodied from scratching the west wall.
Orderlies report he stops only when the corridor clock is covered.
""",
    """Ward II - Bed 06
1949-07-19 04:26
Patient repeats "seven turns, then silence" whenever the overhead lamp flickers.
He insists the date on his chart changes after midnight rounds.
""",
    """Ward III - Bed 02
1949-07-21 01:03
Patient claims the corridor counts backwards from six whenever the nurses pass the steel door.
Sedation ineffective. Writing recovered from blanket hem: flag{patient_06_is_gone}
""",
    """Ward IV - Bed 09
1949-07-27 03:40
Patient cannot remember his own name but can recite the admissions ledger in reverse order.
Morning staff found his chart rewritten in a hand matching no known employee.
""",
    """Ward V - Bed 01
1949-08-01 00:32
Nurse note: records moved from the archive cabinet after lights-out, then returned damp and warm.
Recommend sealing the sixth-room ledger separately from the others.
""",
]

ENCRYPTED_TARGET = [
    251, 11, 19, 13, 152, 204, 184, 31, 49, 117, 130, 40, 105, 206, 157, 46,
    228, 41, 219, 65, 218, 250, 44, 97, 246, 251, 189, 183, 67, 192, 155, 191,
    121, 206,
]

DECRYPT_XOR = [
    65, 76, 87, 98, 109, 120, 131, 142, 153, 164, 175, 186, 197, 208, 219, 230,
    241, 252, 7, 18, 29, 40, 51, 62, 73, 84, 95, 106, 117, 128, 139, 150, 161,
    172,
]

GROUP_MAP_INVERSE = [1, 3, 0, 2]
U64_MASK = 0xFFFFFFFFFFFFFFFF


def rotate_left(value: int, shift: int, width: int = 8) -> int:
    mask = (1 << width) - 1
    shift %= width
    value &= mask
    return ((value << shift) | (value >> (width - shift))) & mask


def rotate_right(value: int, shift: int, width: int = 8) -> int:
    mask = (1 << width) - 1
    shift %= width
    value &= mask
    return ((value >> shift) | (value << (width - shift))) & mask


def rolling_hash(text: str) -> int:
    acc = 0x45D9F3B
    for index, byte in enumerate(text.encode("utf-8")):
        acc = ((acc << 5) - acc + byte + index) & U64_MASK
    return acc


def seed_from_hashes(hashes: list[int]) -> int:
    state = 0xC0FFEE1234ABCDEF
    for index, value in enumerate(hashes):
        state ^= (value + index * 0x9E3779B97F4A7C15) & U64_MASK
        state = rotate_left(state, 7, 64)
    return state


def xorshift64star(state: int) -> int:
    state &= U64_MASK
    state ^= (state >> 12) & U64_MASK
    state ^= (state << 25) & U64_MASK
    state ^= (state >> 27) & U64_MASK
    return (state * 0x2545F4914F6CDD1D) & U64_MASK


def derive_key(seed: int, length: int) -> bytes:
    state = seed
    out = bytearray()
    for _ in range(length):
        state = xorshift64star(state)
        out.append((state >> 56) & 0xFF)
    return bytes(out)


def unswap_groups(data: bytes) -> bytes:
    out = bytearray(len(data))
    for offset in range(0, len(data), 4):
        group = data[offset : offset + 4]
        if len(group) < 4:
            out[offset : offset + len(group)] = group
            continue
        for index, mapped_index in enumerate(GROUP_MAP_INVERSE):
            out[offset + index] = group[mapped_index]
    return bytes(out)


def inverse_transform(target: bytes, key: bytes) -> bytes:
    unswapped = unswap_groups(target)
    recovered = bytearray()
    for index, value in enumerate(unswapped):
        unmixed = value ^ ((index * 7 + 0x13) & 0xFF)
        if index % 2 == 0:
            unmixed = rotate_right(unmixed, 3)
        else:
            unmixed = rotate_left(unmixed, 2)
        recovered.append(unmixed ^ key[index])
    return bytes(recovered)


def main() -> None:
    record_hashes = [rolling_hash(record) for record in ROOM_RECORDS]
    seed = seed_from_hashes(record_hashes)
    key = derive_key(seed, len(ENCRYPTED_TARGET))
    plaintext_target = bytes(a ^ b for a, b in zip(ENCRYPTED_TARGET, DECRYPT_XOR))
    flag = inverse_transform(plaintext_target, key).decode("utf-8")
    print(flag)


if __name__ == "__main__":
    main()
