"""add llm_verdict table and publication verdict references

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-27 12:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0006"
down_revision: str | Sequence[str] | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "llm_verdict",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("task", sa.Text(), nullable=False),
        sa.Column("vulnerability_id", sa.Integer(), nullable=False),
        sa.Column("input_hash", sa.Text(), nullable=False),
        sa.Column("prompt_version", sa.Integer(), nullable=False),
        sa.Column("model", sa.Text(), nullable=False),
        sa.Column("output", sa.Text(), nullable=True),
        sa.Column("is_accepted", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.String(32), nullable=False),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerability.id"],
            name="fk_llm_verdict_vulnerability_id_vulnerability",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_llm_verdict"),
    )
    op.create_index(
        "ix_llm_verdict_vulnerability_id",
        "llm_verdict",
        ["vulnerability_id"],
    )
    with op.batch_alter_table("publication") as batch_op:
        batch_op.add_column(
            sa.Column("summary_verdict_id", sa.Integer(), nullable=True)
        )
        batch_op.add_column(sa.Column("impact_verdict_id", sa.Integer(), nullable=True))
        batch_op.create_foreign_key(
            "fk_publication_summary_verdict_id_llm_verdict",
            "llm_verdict",
            ["summary_verdict_id"],
            ["id"],
        )
        batch_op.create_foreign_key(
            "fk_publication_impact_verdict_id_llm_verdict",
            "llm_verdict",
            ["impact_verdict_id"],
            ["id"],
        )


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table("publication") as batch_op:
        batch_op.drop_constraint(
            "fk_publication_impact_verdict_id_llm_verdict", type_="foreignkey"
        )
        batch_op.drop_constraint(
            "fk_publication_summary_verdict_id_llm_verdict", type_="foreignkey"
        )
        batch_op.drop_column("impact_verdict_id")
        batch_op.drop_column("summary_verdict_id")
    op.drop_index("ix_llm_verdict_vulnerability_id", table_name="llm_verdict")
    op.drop_table("llm_verdict")
