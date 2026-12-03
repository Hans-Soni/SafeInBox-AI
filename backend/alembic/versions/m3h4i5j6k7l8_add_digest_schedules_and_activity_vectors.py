"""add_digest_schedules_and_activity_vectors

Revision ID: m3h4i5j6k7l8
Revises: l2g3h4i5j6k7
Create Date: 2026-12-03 14:25:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'm3h4i5j6k7l8'
down_revision: Union[str, Sequence[str], None] = 'l2g3h4i5j6k7'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create user_digest_schedules and add attachment_count & threat_vectors columns."""
    # 1. user_digest_schedules table for automated 15-day email reporting
    op.create_table(
        'user_digest_schedules',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=True),
        sa.Column('user_email', sa.String(length=255), nullable=False),
        sa.Column('user_index_id', sa.String(length=64), nullable=True),
        sa.Column('digest_enabled', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('cadence_days', sa.SmallInteger(), nullable=False, server_default='15'),
        sa.Column('last_sent_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('next_due_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('last_status', sa.String(length=32), nullable=False, server_default='scheduled'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_user_digest_schedules_id', 'user_digest_schedules', ['id'], unique=False)
    op.create_index('ix_user_digest_schedules_user_id', 'user_digest_schedules', ['user_id'], unique=False)
    op.create_index('ix_user_digest_schedules_user_email', 'user_digest_schedules', ['user_email'], unique=True)
    op.create_index('ix_user_digest_schedules_user_index_id', 'user_digest_schedules', ['user_index_id'], unique=False)
    op.create_index('ix_user_digest_schedules_next_due_at', 'user_digest_schedules', ['next_due_at'], unique=False)
    op.create_index('ix_digest_schedules_enabled_due', 'user_digest_schedules', ['digest_enabled', 'next_due_at'], unique=False)

    # 2. Add attachment_count to security_digest_logs
    op.add_column(
        'security_digest_logs',
        sa.Column('attachment_count', sa.Integer(), nullable=False, server_default='0')
    )

    # 3. Add threat_vectors to email_opens
    op.add_column(
        'email_opens',
        sa.Column('threat_vectors', sa.JSON(), nullable=False, server_default='[]')
    )


def downgrade() -> None:
    """Revert user_digest_schedules, attachment_count, and threat_vectors."""
    op.drop_column('email_opens', 'threat_vectors')
    op.drop_column('security_digest_logs', 'attachment_count')
    op.drop_table('user_digest_schedules')
