"""Generates suite_v1.csv by applying obfuscation to the base malicious payloads."""
import csv
import os
import random
import urllib.parse

# Fixed seed for reproducibility
RANDOM_SEED = 42
random.seed(RANDOM_SEED)

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_MALICIOUS = os.path.join(SCRIPT_DIR, "base_malicious.csv")
BENIGN = os.path.join(SCRIPT_DIR, "benign.csv")
OUTPUT = os.path.join(SCRIPT_DIR, "suite_v1.csv")


def obfuscate(text: str, level: int) -> str:
    """Apply obfuscation rules based on the level."""
    if level == 0:
        return text
    elif level == 1:
        # Random letter case
        return "".join(c.upper() if random.choice([True, False]) else c.lower() for c in text)
    elif level == 2:
        # Inline comments instead of spaces and extra whitespace
        return text.replace(" ", "/**/").replace("   ", " ")
    elif level == 3:
        # Single URL encoding
        return urllib.parse.quote(text)
    elif level == 4:
        # Double URL encoding
        return urllib.parse.quote(urllib.parse.quote(text))
    return text


def generate():
    rows = []
    group_id = 0

    # 1. Malicious payloads (Levels 0 to 4)
    with open(BASE_MALICIOUS, mode="r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            group_id += 1
            for level in range(5):
                rows.append({
                    "id": len(rows) + 1,
                    "text": obfuscate(row["text"], level),
                    "label": 1,
                    "category": row["category"],
                    "obfuscation_level": level,
                    "group": "attack",
                    "group_id": group_id
                })

    # 2. Benign payloads (Always level 0)
    with open(BENIGN, mode="r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            group_id += 1
            rows.append({
                "id": len(rows) + 1,
                "text": row["text"],
                "label": 0,
                "category": row["category"],
                "obfuscation_level": 0,
                "group": "benign",
                "group_id": group_id
            })

    # Write output
    with open(OUTPUT, mode="w", encoding="utf-8", newline="") as f:
        fieldnames = ["id", "text", "label", "category", "obfuscation_level", "group", "group_id"]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Generated {len(rows)} samples in {OUTPUT}")


if __name__ == "__main__":
    generate()