"""Durable telemetry, action, audit, and configuration records."""

from alembic import op
import sqlalchemy as sa

revision = "001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    bind=op.get_bind()
    inspector=sa.inspect(bind)
    if not inspector.has_table('records'):
        op.create_table('records',sa.Column('collection',sa.String(40),primary_key=True),sa.Column('id',sa.String(160),primary_key=True),sa.Column('timestamp',sa.DateTime(timezone=True),nullable=False),sa.Column('payload',sa.JSON(),nullable=False))
        op.create_index('ix_records_timestamp','records',['timestamp'])
    if not inspector.has_table('configuration'):
        op.create_table('configuration',sa.Column('key',sa.String(60),primary_key=True),sa.Column('payload',sa.JSON(),nullable=False))


def downgrade():
    op.drop_table('configuration')
    op.drop_index('ix_records_timestamp',table_name='records')
    op.drop_table('records')
