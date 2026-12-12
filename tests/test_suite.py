import csv
import os
import pytest
from app.extensions import db as _db
from app.models import TestSuite
from app.suite.loader import load_suite_csv
TestSuite.__test__ = False


@pytest.fixture
def sample_csv(tmp_path):
    f = tmp_path / "test.csv"
    with open(f, mode="w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["id", "text", "label", "category", "obfuscation_level", "group"])
        writer.writerow([1, "' OR 1=1", 1, "auth_bypass", 0, "attack"])
        writer.writerow([2, "hello", 0, "names", 0, "benign"])
    return str(f)


def test_load_suite(app, sample_csv):
    with app.app_context():
        suite = load_suite_csv(sample_csv, "test", "1")
        assert suite.n_samples == 2
        assert len(suite.samples) == 2


def test_load_suite_is_idempotent(app, sample_csv):
    with app.app_context():
        load_suite_csv(sample_csv, "test", "1")
        load_suite_csv(sample_csv, "test", "1")
        count = _db.session.execute(_db.select(TestSuite)).scalars().all()
        assert len(count) == 1