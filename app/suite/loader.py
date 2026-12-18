"""Logic to validate, inspect, and load CSV test suites into the database."""
from collections import Counter
import csv
import hashlib
import io
import os
from sqlalchemy.exc import IntegrityError
from ..audit.service import log_event
from ..extensions import db
from ..models import TestRun, TestSuite, SuiteSample

REQUIRED_COLUMNS = ("text", "label", "category", "obfuscation_level")
MAX_CSV_BYTES = 10 * 1024 * 1024  # 10 MiB upload/file safety cap
MAX_CSV_ROWS = 50_000
MAX_CATEGORY_LENGTH = 32
MAX_OBFUSCATION_LEVEL = 10
MAX_REPORTED_ERRORS = 20


def inspect_suite_csv(
    filepath: str,
    *,
    deduplicate: bool = False,
    max_bytes: int = MAX_CSV_BYTES,
    max_rows: int = MAX_CSV_ROWS,
) -> dict:
    """Validate a suite CSV without mutating the DB and return parsed rows plus metadata."""
    if not os.path.isfile(filepath):
        raise ValueError(f"Suite CSV file not found: {os.path.basename(filepath)}")

    file_size = os.path.getsize(filepath)
    if file_size > max_bytes:
        raise ValueError(
            f"Suite CSV exceeds maximum allowed size of {max_bytes} bytes ({file_size} bytes)."
        )
    if file_size == 0:
        raise ValueError("Suite CSV file is empty.")

    with open(filepath, "rb") as f:
        file_bytes = f.read(max_bytes + 1)
    if len(file_bytes) > max_bytes:
        raise ValueError(f"Suite CSV exceeds maximum allowed size of {max_bytes} bytes.")

    sha256 = hashlib.sha256(file_bytes).hexdigest()
    try:
        content = file_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("Suite CSV must be valid UTF-8 encoded text.") from exc

    reader = csv.DictReader(io.StringIO(content, newline=""))
    raw_fields = reader.fieldnames
    if not raw_fields:
        raise ValueError("Suite CSV is missing a header row.")

    cleaned_fields = [c.strip() if isinstance(c, str) else "" for c in raw_fields]
    if any(not c for c in cleaned_fields):
        raise ValueError("Suite CSV header contains an empty column name.")
    if len(cleaned_fields) != len(set(cleaned_fields)):
        raise ValueError("Suite CSV header contains duplicate column names.")

    missing = [col for col in REQUIRED_COLUMNS if col not in cleaned_fields]
    if missing:
        hint = ""
        if set(cleaned_fields) == {"id", "text", "category"}:
            hint = (
                " This looks like a source input CSV (e.g., benign.csv or base_malicious.csv); "
                "generate a suite CSV with testsuite/build_suite.py first."
            )
        raise ValueError(
            f"Suite CSV is missing required column(s): {', '.join(missing)}.{hint}"
        )

    # Remap DictReader keys cleanly if headers had surrounding whitespace.
    reader.fieldnames = cleaned_fields

    parsed_rows: list[tuple[str, int, str, int]] = []
    errors: list[str] = []
    total_invalid = 0
    seen_pairs: dict[tuple[str, int], int] = {}
    duplicate_count = 0
    skipped_duplicates = 0
    row_count = 0

    for line_no, row in enumerate(reader, start=2):
        row_count += 1
        if row_count > max_rows:
            raise ValueError(f"Suite CSV exceeds maximum allowed row count of {max_rows}.")

        if None in row:
            total_invalid += 1
            if len(errors) < MAX_REPORTED_ERRORS:
                errors.append(f"Row {line_no}: extra unexpected column value(s).")
            continue

        raw_text = row.get("text")
        raw_label = row.get("label")
        raw_category = row.get("category")
        raw_level = row.get("obfuscation_level")

        row_errs: list[str] = []
        if raw_text is None or not raw_text.strip():
            row_errs.append("empty or missing 'text'")
        if raw_category is None or not raw_category.strip():
            row_errs.append("empty or missing 'category'")
        elif len(raw_category.strip()) > MAX_CATEGORY_LENGTH:
            row_errs.append(f"'category' exceeds {MAX_CATEGORY_LENGTH} characters")

        label: int | None = None
        label_str = (raw_label or "").strip()
        if label_str in ("0", "1"):
            label = int(label_str)
        else:
            row_errs.append(f"invalid 'label' ({raw_label!r}); expected 0 or 1")

        obf_level: int | None = None
        level_str = (raw_level or "").strip()
        if level_str.isdigit():
            val = int(level_str)
            if 0 <= val <= MAX_OBFUSCATION_LEVEL:
                obf_level = val
            else:
                row_errs.append(
                    f"'obfuscation_level' {val} out of range 0..{MAX_OBFUSCATION_LEVEL}"
                )
        else:
            row_errs.append(f"invalid 'obfuscation_level' ({raw_level!r}); expected integer 0..{MAX_OBFUSCATION_LEVEL}")

        if row_errs:
            total_invalid += 1
            if len(errors) < MAX_REPORTED_ERRORS:
                errors.append(f"Row {line_no}: " + "; ".join(row_errs))
            continue

        assert raw_text is not None and raw_category is not None and label is not None and obf_level is not None
        pair = (raw_text, label)
        if pair in seen_pairs:
            duplicate_count += 1
            if deduplicate:
                skipped_duplicates += 1
                continue
        else:
            seen_pairs[pair] = line_no

        parsed_rows.append((raw_text, label, raw_category.strip(), obf_level))

    if total_invalid > 0:
        detail = "; ".join(errors)
        if total_invalid > MAX_REPORTED_ERRORS:
            detail += f" ... and {total_invalid - MAX_REPORTED_ERRORS} more invalid row(s)"
        raise ValueError(f"Suite CSV has {total_invalid} invalid row(s): {detail}")

    if not parsed_rows:
        raise ValueError("Suite CSV contains no valid sample rows.")

    class_dist = {0: 0, 1: 0}
    cat_counts: Counter[str] = Counter()
    level_counts: Counter[int] = Counter()
    for _text, label, category, obf_level in parsed_rows:
        class_dist[label] += 1
        cat_counts[category] += 1
        level_counts[obf_level] += 1

    return {
        "sha256": sha256,
        "rows": parsed_rows,
        "n_samples": len(parsed_rows),
        "class_distribution": class_dist,
        "categories": dict(sorted(cat_counts.items())),
        "obfuscation_levels": dict(sorted(level_counts.items())),
        "duplicate_count": duplicate_count,
        "skipped_duplicates": skipped_duplicates,
        "invalid_rows": [],
    }


def get_suite_metadata(suite: TestSuite) -> dict:
    """Compute summary metadata (class distribution, categories, duplicates) from DB."""
    label_rows = db.session.execute(
        db.select(SuiteSample.label, db.func.count())
        .where(SuiteSample.suite_id == suite.id)
        .group_by(SuiteSample.label)
    ).all()
    class_dist = {0: 0, 1: 0}
    for label, count in label_rows:
        class_dist[int(label)] = int(count)

    cat_rows = db.session.execute(
        db.select(SuiteSample.category, db.func.count())
        .where(SuiteSample.suite_id == suite.id)
        .group_by(SuiteSample.category)
        .order_by(SuiteSample.category)
    ).all()
    level_rows = db.session.execute(
        db.select(SuiteSample.obfuscation_level, db.func.count())
        .where(SuiteSample.suite_id == suite.id)
        .group_by(SuiteSample.obfuscation_level)
        .order_by(SuiteSample.obfuscation_level)
    ).all()

    total_rows = sum(class_dist.values())
    distinct_pairs = db.session.execute(
        db.select(db.func.count()).select_from(
            db.select(SuiteSample.text, SuiteSample.label)
            .where(SuiteSample.suite_id == suite.id)
            .distinct()
            .subquery()
        )
    ).scalar_one()

    return {
        "n_samples": total_rows,
        "class_distribution": class_dist,
        "categories": {cat: int(cnt) for cat, cnt in cat_rows},
        "obfuscation_levels": {int(lvl): int(cnt) for lvl, cnt in level_rows},
        "duplicate_count": max(total_rows - int(distinct_pairs), 0),
    }


def load_suite_csv(
    filepath: str,
    name: str,
    version: str,
    *,
    deduplicate: bool = False,
    max_bytes: int = MAX_CSV_BYTES,
    max_rows: int = MAX_CSV_ROWS,
) -> TestSuite:
    """Validate the CSV, compute its hash, and load it atomically if not already loaded."""
    name = (name or "").strip()
    version = (version or "").strip()
    if not name or len(name) > 64:
        raise ValueError("Suite name must be between 1 and 64 characters.")
    if not version or len(version) > 32:
        raise ValueError("Suite version must be between 1 and 32 characters.")

    inspected = inspect_suite_csv(
        filepath, deduplicate=deduplicate, max_bytes=max_bytes, max_rows=max_rows
    )
    sha256 = inspected["sha256"]
    parsed_rows = inspected["rows"]

    existing = db.session.execute(
        db.select(TestSuite).filter_by(name=name, version=version)
    ).scalar_one_or_none()

    if existing:
        if existing.sha256 == sha256 and existing.n_samples == len(parsed_rows):
            print(f"Suite {name} v{version} is already loaded and unchanged.")
            return existing
        run_count = db.session.execute(
            db.select(db.func.count()).select_from(TestRun).where(TestRun.suite_id == existing.id)
        ).scalar_one()
        if run_count:
            raise ValueError(
                f"Cannot reload suite {name} v{version}: {run_count} test run(s) reference it. "
                "Load the updated CSV under a new version instead."
            )
        print(f"Suite {name} v{version} exists but the file or options changed. Reloading...")

    try:
        if existing:
            db.session.delete(existing)
            db.session.flush()

        suite = TestSuite(
            name=name, version=version, sha256=sha256, n_samples=len(parsed_rows)
        )
        db.session.add(suite)
        db.session.flush()  # get suite.id

        for text, label, category, obf_level in parsed_rows:
            db.session.add(
                SuiteSample(
                    suite_id=suite.id,
                    text=text,
                    label=label,
                    category=category,
                    obfuscation_level=obf_level,
                )
            )
        log_event(
            "suite_reloaded" if existing else "suite_loaded",
            user_id=None,
            details={
                "suite_id": suite.id,
                "name": name,
                "version": version,
                "n_samples": len(parsed_rows),
                "sha256_prefix": sha256[:16],
                "deduplicate": deduplicate,
                "duplicate_count": inspected["duplicate_count"],
            },
        )
        db.session.commit()
    except IntegrityError as exc:
        db.session.rollback()
        raise ValueError(f"Suite {name} v{version} conflicts with an existing suite record.") from exc
    except Exception:
        db.session.rollback()
        raise

    print(
        f"Loaded {len(parsed_rows)} samples into suite {name} v{version} "
        f"(benign={inspected['class_distribution'][0]}, "
        f"malicious={inspected['class_distribution'][1]}, "
        f"duplicates={inspected['duplicate_count']})."
    )
    return suite