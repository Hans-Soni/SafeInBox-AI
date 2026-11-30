"""add_email_opens_and_attachment_actions_tables

Revision ID: l2g3h4i5j6k7
Revises: k1f2a3b4c5d6
Create Date: 2026-11-30 19:50:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'l2g3h4i5j6k7'
down_revision: Union[str, Sequence[str], None] = 'k1f2a3b4c5d6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create email_opens and attachment_actions tables with indexes for high-speed audit logging."""
    # 1. email_opens table
    op.create_table(
        'email_opens',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_email', sa.String(length=255), nullable=False),
        sa.Column('user_index_id', sa.String(length=64), nullable=True),
        sa.Column('email_hash', sa.String(length=64), nullable=False),
        sa.Column('sender_domain', sa.String(length=128), nullable=True),
        sa.Column('subject_preview', sa.String(length=128), nullable=True),
        sa.Column('risk_score', sa.SmallInteger(), nullable=False, server_default='0'),
        sa.Column('risk_level', sa.String(length=16), nullable=False, server_default='SAFE'),
        sa.Column('url_count', sa.SmallInteger(), nullable=False, server_default='0'),
        sa.Column('attachment_count', sa.SmallInteger(), nullable=False, server_default='0'),
        sa.Column('is_encrypted', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('encrypted_payload', sa.Text(), nullable=True),
        sa.Column('integrity_hash', sa.String(length=64), nullable=True),
        sa.Column('opened_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_email_opens_id', 'email_opens', ['id'], unique=False)
    op.create_index('ix_email_opens_user_email', 'email_opens', ['user_email'], unique=False)
    op.create_index('ix_email_opens_user_index_id', 'email_opens', ['user_index_id'], unique=False)
    op.create_index('ix_email_opens_email_hash', 'email_opens', ['email_hash'], unique=False)
    op.create_index('ix_email_opens_opened_at', 'email_opens', ['opened_at'], unique=False)
    op.create_index('ix_email_opens_user_opened', 'email_opens', ['user_email', 'opened_at'], unique=False)
    op.create_index('ix_email_opens_hash_user', 'email_opens', ['email_hash', 'user_email'], unique=False)

    # 2. attachment_actions table
    op.create_table(
        'attachment_actions',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_email', sa.String(length=255), nullable=False),
        sa.Column('user_index_id', sa.String(length=64), nullable=True),
        sa.Column('filename', sa.String(length=255), nullable=False),
        sa.Column('file_extension', sa.String(length=32), nullable=False),
        sa.Column('file_hash', sa.String(length=64), nullable=True),
        sa.Column('file_size_bytes', sa.BigInteger(), nullable=True),
        sa.Column('risk_score', sa.SmallInteger(), nullable=False, server_default='0'),
        sa.Column('risk_level', sa.String(length=16), nullable=False, server_default='SAFE'),
        sa.Column('threat_vectors', sa.JSON(), nullable=False),
        sa.Column('action_type', sa.String(length=32), nullable=False, server_default='clicked'),
        sa.Column('email_context_hash', sa.String(length=64), nullable=True),
        sa.Column('is_encrypted', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('encrypted_payload', sa.Text(), nullable=True),
        sa.Column('integrity_hash', sa.String(length=64), nullable=True),
        sa.Column('clicked_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_attachment_actions_id', 'attachment_actions', ['id'], unique=False)
    op.create_index('ix_attachment_actions_user_email', 'attachment_actions', ['user_email'], unique=False)
    op.create_index('ix_attachment_actions_user_index_id', 'attachment_actions', ['user_index_id'], unique=False)
    op.create_index('ix_attachment_actions_file_hash', 'attachment_actions', ['file_hash'], unique=False)
    op.create_index('ix_attachment_actions_email_context_hash', 'attachment_actions', ['email_context_hash'], unique=False)
    op.create_index('ix_attachment_actions_clicked_at', 'attachment_actions', ['clicked_at'], unique=False)
    op.create_index('ix_att_actions_user_clicked', 'attachment_actions', ['user_email', 'clicked_at'], unique=False)
    op.create_index('ix_att_actions_hash_user', 'attachment_actions', ['file_hash', 'user_email'], unique=False)


def downgrade() -> None:
    """Drop email_opens and attachment_actions tables and their indexes."""
    op.drop_table('attachment_actions')
    op.drop_table('email_opens')
