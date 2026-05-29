import json
from pathlib import Path


REAL_FLAG = "flag{the_sixth_ward_remembers_all}"
FAKE_FLAG = "flag{patient_06_is_gone}"
TLS_BIAS_MASK = 0x5A
_U64_MASK = 0xFFFFFFFFFFFFFFFF
_GROUP_MAP = [2, 0, 3, 1]
_GROUP_MAP_INVERSE = [1, 3, 0, 2]


def load_records():
    resources_dir = (
        Path(__file__).resolve().parents[1] / "resources" / "records"
    )
    return [
        (resources_dir / f"room{index}.txt").read_text(encoding="utf-8")
        for index in range(1, 7)
    ]


def rolling_hash(text):
    acc = 0x45D9F3B
    for index, byte in enumerate(text.encode("utf-8")):
        acc = ((acc << 5) - acc + byte + index) & _U64_MASK
    return acc


def rotate_left(value, shift, width=8):
    mask = (1 << width) - 1
    shift %= width
    value &= mask
    return ((value << shift) | (value >> (width - shift))) & mask


def rotate_right(value, shift, width=8):
    mask = (1 << width) - 1
    shift %= width
    value &= mask
    return ((value >> shift) | (value << (width - shift))) & mask


def seed_from_hashes(hashes):
    state = 0xC0FFEE1234ABCDEF
    for index, value in enumerate(hashes):
        state ^= (value + index * 0x9E3779B97F4A7C15) & _U64_MASK
        state = rotate_left(state, 7, 64)
    return state


def xorshift64star(state):
    state &= _U64_MASK
    state ^= (state >> 12) & _U64_MASK
    state ^= (state << 25) & _U64_MASK
    state ^= (state >> 27) & _U64_MASK
    return (state * 0x2545F4914F6CDD1D) & _U64_MASK


def derive_key(seed, length):
    state = seed
    key = bytearray()
    for _ in range(length):
        state = xorshift64star(state)
        key.append((state >> 56) & 0xFF)
    return bytes(key)


def _swap_groups(data):
    output = bytearray(len(data))
    for offset in range(0, len(data), 4):
        group = data[offset : offset + 4]
        # Only full 4-byte chunks are permuted; the tail stays in place.
        if len(group) < 4:
            output[offset : offset + len(group)] = group
            continue
        for index, mapped_index in enumerate(_GROUP_MAP):
            output[offset + index] = group[mapped_index]
    return bytes(output)


def _unswap_groups(data):
    output = bytearray(len(data))
    for offset in range(0, len(data), 4):
        group = data[offset : offset + 4]
        # Reverse the fixed 4-byte permutation while leaving short tails untouched.
        if len(group) < 4:
            output[offset : offset + len(group)] = group
            continue
        for index, mapped_index in enumerate(_GROUP_MAP_INVERSE):
            output[offset + index] = group[mapped_index]
    return bytes(output)


def forward_transform(flag, key):
    flag_bytes = flag.encode("utf-8")
    transformed = bytearray()
    for index, value in enumerate(flag_bytes):
        # Each byte gets position-dependent xor/rotate/xor mixing before group swap.
        mixed = value ^ key[index]
        if index % 2 == 0:
            mixed = rotate_left(mixed, 3)
        else:
            mixed = rotate_right(mixed, 2)
        mixed ^= (index * 7 + 0x13) & 0xFF
        transformed.append(mixed)
    return _swap_groups(bytes(transformed))


def inverse_transform(target, key):
    unswapped = _unswap_groups(target)
    recovered = bytearray()
    for index, value in enumerate(unswapped):
        # Undo the position-dependent mixing in reverse order after unswapping.
        unmixed = value ^ ((index * 7 + 0x13) & 0xFF)
        if index % 2 == 0:
            unmixed = rotate_right(unmixed, 3)
        else:
            unmixed = rotate_left(unmixed, 2)
        recovered.append(unmixed ^ key[index])
    return bytes(recovered)


def build_challenge_data(flag=REAL_FLAG):
    records = load_records()
    record_hashes = [rolling_hash(record) for record in records[:5]]
    seed = seed_from_hashes(record_hashes)
    dynamic_key = derive_key(seed, len(flag))
    plaintext_target = forward_transform(flag, dynamic_key)
    decrypt_xor = bytes(
        ((index * 11 + 0x41) & 0xFF) for index in range(len(flag))
    )
    encrypted_target = bytes(
        value ^ decrypt_xor[index] for index, value in enumerate(plaintext_target)
    )
    return {
        "records": records,
        "record_hashes": record_hashes,
        "seed": seed,
        "dynamic_key": dynamic_key,
        "plaintext_target": plaintext_target,
        "decrypt_xor": decrypt_xor,
        "encrypted_target": encrypted_target,
        "fake_flag": FAKE_FLAG,
        "tls_bias_mask": TLS_BIAS_MASK,
    }


def _format_byte_array(name, values):
    rendered = ", ".join(f"0x{value:02X}" for value in values)
    return f"inline constexpr std::uint8_t {name}[] = {{{rendered}}};"


def render_header(data):
    lines = [
        "#pragma once",
        "",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "namespace sixthward {",
        f"inline constexpr std::size_t kFlagLength = {len(data['encrypted_target'])};",
        f"inline constexpr std::uint8_t kTlsBiasMask = 0x{TLS_BIAS_MASK:02X};",
        _format_byte_array("kEncryptedTarget", data["encrypted_target"]),
        _format_byte_array("kDecryptXor", data["decrypt_xor"]),
        "}  // namespace sixthward",
        "",
    ]
    return "\n".join(lines)


def render_json(data):
    payload = {
        "flag_length": len(data["encrypted_target"]),
        "encrypted_target": list(data["encrypted_target"]),
        "decrypt_xor": list(data["decrypt_xor"]),
        "fake_flag": data["fake_flag"],
    }
    return json.dumps(payload, indent=2) + "\n"


def main():
    repo_root = Path(__file__).resolve().parents[2]
    data = build_challenge_data()
    header_path = repo_root / "challenge" / "include" / "challenge_data.hpp"
    json_path = repo_root / "challenge" / "generated" / "challenge_data.json"
    header_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    header_path.write_text(render_header(data), encoding="utf-8")
    json_path.write_text(render_json(data), encoding="utf-8")


if __name__ == "__main__":
    main()
