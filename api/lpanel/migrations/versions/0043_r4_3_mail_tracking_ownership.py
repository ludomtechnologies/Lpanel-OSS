"""Give each site ownership period a non-reusable mail tracking generation."""

import sqlalchemy as sa
from alembic import op

revision = "0043"
down_revision = "0042"


def upgrade() -> None:
    op.create_table(
        "mail_tracking_ownership",
        sa.Column("generation", sa.Integer(), primary_key=True),
        sa.Column(
            "site_id",
            sa.Integer(),
            sa.ForeignKey("sites.id", ondelete="CASCADE"),
            nullable=False,
            unique=True,
        ),
        sqlite_autoincrement=True,
    )
    op.execute("INSERT INTO mail_tracking_ownership (site_id) SELECT id FROM sites")
    op.execute("""
        CREATE TRIGGER mail_tracking_site_created AFTER INSERT ON sites
        BEGIN
            INSERT INTO mail_tracking_ownership (site_id) VALUES (NEW.id);
        END
    """)
    op.execute("""
        CREATE TRIGGER mail_tracking_site_reassigned
        AFTER UPDATE OF account_id, domain ON sites
        WHEN OLD.account_id != NEW.account_id OR OLD.domain != NEW.domain
        BEGIN
            DELETE FROM mail_tracking_ownership WHERE site_id = NEW.id;
            INSERT INTO mail_tracking_ownership (site_id) VALUES (NEW.id);
        END
    """)
    op.execute("""
        CREATE TRIGGER mail_tracking_account_reassigned
        AFTER UPDATE OF owner_user_id ON accounts
        WHEN OLD.owner_user_id != NEW.owner_user_id
        BEGIN
            DELETE FROM mail_tracking_ownership
            WHERE site_id IN (SELECT id FROM sites WHERE account_id = NEW.id);
            INSERT INTO mail_tracking_ownership (site_id)
            SELECT id FROM sites WHERE account_id = NEW.id;
        END
    """)


def downgrade() -> None:
    op.execute("DROP TRIGGER mail_tracking_account_reassigned")
    op.execute("DROP TRIGGER mail_tracking_site_reassigned")
    op.execute("DROP TRIGGER mail_tracking_site_created")
    op.drop_table("mail_tracking_ownership")
