"""The question engine's per-hunt state: one row per question asked on a source, the lead board's entries with their
answer rows and cited-record locators, and the network views. Every table is keyed by hunt first and cascades from the
hunt, so hunt deletion removes its rows in bounded batches.

Revision ID: 0052
Revises: 0051
"""
import sqlalchemy as sa
from alembic import op

revision = "0052"
down_revision = "0051"
branch_labels = None
depends_on = None


def _begin():
    connection = op.get_bind()
    if connection.dialect.name == "sqlite" and not connection.connection.driver_connection.in_transaction:
        connection.exec_driver_sql("BEGIN")
    return connection


def _hunt():
    return sa.Column("hunt_id", sa.String(), sa.ForeignKey("hunt.id", ondelete="CASCADE"), primary_key=True)


def upgrade() -> None:
    _begin()
    op.create_table(
        "question_run",
        _hunt(),
        sa.Column("question_id", sa.String(), primary_key=True),
        sa.Column("target", sa.String(), primary_key=True),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("rule_ids", sa.JSON(), nullable=False),
        sa.Column("family", sa.String(), nullable=False),
        sa.Column("strong", sa.Boolean(), nullable=False),
        sa.Column("state", sa.String(), nullable=False),
        sa.Column("n", sa.Integer()),
        sa.Column("u", sa.Integer()),
        sa.Column("reason", sa.Text()),
        sa.Column("steps", sa.JSON(), nullable=False),
        sa.Column("requests", sa.Integer(), nullable=False),
        sa.Column("rows_read", sa.Integer(), nullable=False),
        sa.Column("records_fetched", sa.Integer(), nullable=False),
        sa.Column("stream_records", sa.Integer(), nullable=False),
        sa.Column("elapsed_ms", sa.Integer(), nullable=False),
    )
    op.create_index("ix_question_run_seq", "question_run", ["hunt_id", "seq"])
    op.create_table(
        "lead_entry",
        _hunt(),
        sa.Column("entry_key", sa.String(), primary_key=True),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("question_id", sa.String(), nullable=False),
        sa.Column("rule_ids", sa.JSON(), nullable=False),
        sa.Column("target", sa.String(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("strong", sa.Boolean(), nullable=False),
        sa.Column("lane", sa.String(), nullable=False),
        sa.Column("severity", sa.String(), nullable=False),
        sa.Column("n", sa.Integer(), nullable=False),
        sa.Column("n_cited", sa.Integer(), nullable=False),
        sa.Column("complete", sa.Boolean(), nullable=False),
        sa.Column("row_count", sa.Integer(), nullable=False),
        sa.Column("rows_total", sa.Integer()),
        sa.Column("hosts", sa.Integer()),
        sa.Column("query", sa.JSON()),
        sa.Column("first_ts", sa.DateTime(timezone=True)),
        sa.Column("last_ts", sa.DateTime(timezone=True)),
        sa.Column("entities", sa.JSON(), nullable=False),
        sa.Column("attack", sa.JSON(), nullable=False),
        sa.Column("benign", sa.JSON(), nullable=False),
        sa.Column("next_checks", sa.JSON(), nullable=False),
        sa.Column("notes", sa.JSON(), nullable=False),
        sa.Column("sort_key", sa.String(), nullable=False),
        sa.Column("rank", sa.Integer()),
    )
    op.create_index("ix_lead_entry_sort", "lead_entry", ["hunt_id", "sort_key"])
    op.create_index("ix_lead_entry_rank", "lead_entry", ["hunt_id", "rank"])
    op.create_index("ix_lead_entry_seq", "lead_entry", ["hunt_id", "seq"])
    op.create_table(
        "lead_row",
        _hunt(),
        sa.Column("entry_key", sa.String(), primary_key=True),
        sa.Column("ordinal", sa.Integer(), primary_key=True),
        sa.Column("key", sa.JSON(), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.Column("measure", sa.JSON()),
        sa.Column("hosts", sa.JSON(), nullable=False),
        sa.Column("hosts_total", sa.Integer()),
        sa.Column("first_ts", sa.DateTime(timezone=True)),
        sa.Column("last_ts", sa.DateTime(timezone=True)),
        sa.Column("query", sa.JSON()),
        sa.Column("exemplars", sa.JSON(), nullable=False),
    )
    op.create_table(
        "lead_locator",
        _hunt(),
        sa.Column("entry_key", sa.String(), primary_key=True),
        sa.Column("doc_index", sa.String(), primary_key=True),
        sa.Column("doc_id", sa.String(), primary_key=True),
        sa.Column("ts", sa.DateTime(timezone=True)),
        sqlite_with_rowid=False,
    )
    op.create_table(
        "view_result",
        _hunt(),
        sa.Column("view_id", sa.String(), primary_key=True),
        sa.Column("target", sa.String(), primary_key=True),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("rows", sa.JSON(), nullable=False),
        sa.Column("rows_total", sa.Integer()),
        sa.Column("partial", sa.Boolean(), nullable=False),
        sa.Column("query", sa.JSON()),
    )
    op.create_index("ix_view_result_seq", "view_result", ["hunt_id", "seq"])


def downgrade() -> None:
    _begin()
    op.drop_index("ix_view_result_seq", table_name="view_result")
    op.drop_table("view_result")
    op.drop_table("lead_locator")
    op.drop_table("lead_row")
    op.drop_index("ix_lead_entry_seq", table_name="lead_entry")
    op.drop_index("ix_lead_entry_rank", table_name="lead_entry")
    op.drop_index("ix_lead_entry_sort", table_name="lead_entry")
    op.drop_table("lead_entry")
    op.drop_index("ix_question_run_seq", table_name="question_run")
    op.drop_table("question_run")
