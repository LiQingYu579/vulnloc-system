"""support PA-SRank runtime evidence and unbounded ranking scores

Revision ID: 0003
Revises: 0002
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0003"
down_revision: Union[str, None] = "0002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("rank_results") as batch_op:
        batch_op.drop_constraint("ck_rank_result_score_range", type_="check")
        batch_op.alter_column("score", existing_type=sa.Numeric(8, 6), type_=sa.Numeric(20, 12), nullable=False)
        batch_op.add_column(sa.Column("removed_fragment_evidence", sa.Numeric(12, 8), nullable=True))
        batch_op.add_column(sa.Column("added_fragment_evidence", sa.Numeric(12, 8), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("rank_results") as batch_op:
        batch_op.drop_column("added_fragment_evidence")
        batch_op.drop_column("removed_fragment_evidence")
        batch_op.alter_column("score", existing_type=sa.Numeric(20, 12), type_=sa.Numeric(8, 6), nullable=False)
        batch_op.create_check_constraint("ck_rank_result_score_range", "score >= 0 AND score <= 1")

