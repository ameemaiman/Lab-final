"""Logic to load a CSV file into the database."""
import csv
import hashlib
import os
from ..extensions import db
from ..models import TestSuite, SuiteSample


def load_suite_csv(filepath: str, name: str, version: str) -> TestSuite:
    """Read the CSV, compute its hash, and load it if not already loaded."""
    with open(filepath, "rb") as f:
        file_bytes = f.read()
        sha256 = hashlib.sha256(file_bytes).hexdigest()

    # Check if this exact suite already exists
    existing = db.session.execute(
        db.select(TestSuite).filter_by(name=name, version=version)
    ).scalar_one_or_none()

    if existing:
        if existing.sha256 == sha256:
            print(f"Suite {name} v{version} is already loaded and unchanged.")
            return existing
        else:
            print(f"Suite {name} v{version} exists but the file has changed. Reloading...")
            db.session.delete(existing)
            db.session.commit()

    # Create new suite
    suite = TestSuite(name=name, version=version, sha256=sha256, n_samples=0)
    db.session.add(suite)
    db.session.flush() # get suite.id

    count = 0
    with open(filepath, mode="r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            db.session.add(SuiteSample(
                suite_id=suite.id,
                text=row["text"],
                label=int(row["label"]),
                category=row["category"],
                obfuscation_level=int(row["obfuscation_level"])
            ))
            count += 1

    suite.n_samples = count
    db.session.commit()
    print(f"Loaded {count} samples into suite {name} v{version}.")
    return suite