"""add publication.impact_code, impact_source, impact_evidence

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-06 12:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0005"
down_revision: str | Sequence[str] | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table("publication") as batch_op:
        batch_op.add_column(sa.Column("impact_code", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("impact_source", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("impact_evidence", sa.Text(), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table("publication") as batch_op:
        batch_op.drop_column("impact_evidence")
        batch_op.drop_column("impact_source")
        batch_op.drop_column("impact_code")
