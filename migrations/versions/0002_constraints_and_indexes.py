"""Add missing unique index on test_suite and FK/query indexes.

Using a unique index avoids rebuilding test_suite under SQLite, preserving
all rows and keeping foreign-key enforcement active throughout the migration.

Revision ID: 0002_constraints_and_indexes
Revises: 0001_baseline_schema
Create Date: 2026-12-17 00:01:00.000000
"""

from alembic import op

revision = "0002_constraints_and_indexes"
down_revision = "0001_baseline_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "uq_test_suite_name_version",
        "test_suite",
        ["name", "version"],
        unique=True,
    )
    op.create_index("ix_audit_log_user_id", "audit_log", ["user_id"], unique=False)
    op.create_index(
        "ix_registered_model_registered_by",
        "registered_model",
        ["registered_by"],
        unique=False,
    )
    op.create_index("ix_live_event_user_id", "live_event", ["user_id"], unique=False)
    op.create_index("ix_live_event_model_id", "live_event", ["model_id"], unique=False)
    op.create_index(
        "ix_live_event_timestamp", "live_event", ["timestamp"], unique=False
    )
    op.create_index("ix_test_run_user_id", "test_run", ["user_id"], unique=False)
    op.create_index("ix_test_run_model_id", "test_run", ["model_id"], unique=False)
    op.create_index("ix_test_run_suite_id", "test_run", ["suite_id"], unique=False)
    op.create_index("ix_test_run_status", "test_run", ["status"], unique=False)
    op.create_index(
        "ix_test_result_sample_id", "test_result", ["sample_id"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_test_result_sample_id", table_name="test_result")
    op.drop_index("ix_test_run_status", table_name="test_run")
    op.drop_index("ix_test_run_suite_id", table_name="test_run")
    op.drop_index("ix_test_run_model_id", table_name="test_run")
    op.drop_index("ix_test_run_user_id", table_name="test_run")
    op.drop_index("ix_live_event_timestamp", table_name="live_event")
    op.drop_index("ix_live_event_model_id", table_name="live_event")
    op.drop_index("ix_live_event_user_id", table_name="live_event")
    op.drop_index(
        "ix_registered_model_registered_by", table_name="registered_model"
    )
    op.drop_index("ix_audit_log_user_id", table_name="audit_log")
    op.drop_index("uq_test_suite_name_version", table_name="test_suite")
