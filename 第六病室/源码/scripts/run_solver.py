import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from generate_data import (  # noqa: E402
    derive_key,
    inverse_transform,
    load_records,
    rolling_hash,
    seed_from_hashes,
)


def main():
    challenge_root = ROOT.parent
    metadata = json.loads(
        (challenge_root / "generated" / "challenge_data.json").read_text(
            encoding="utf-8"
        )
    )
    records = load_records()
    record_hashes = [rolling_hash(record) for record in records[:5]]
    seed = seed_from_hashes(record_hashes)
    dynamic_key = derive_key(seed, metadata["flag_length"])
    plaintext_target = bytes(
        left ^ right
        for left, right in zip(
            metadata["encrypted_target"], metadata["decrypt_xor"]
        )
    )
    flag = inverse_transform(plaintext_target, dynamic_key).decode("utf-8")
    print(flag)


if __name__ == "__main__":
    main()
