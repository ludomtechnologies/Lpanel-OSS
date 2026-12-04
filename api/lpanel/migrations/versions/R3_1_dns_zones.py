"""Persist desired DNS zones and publication receipts."""

import json

import sqlalchemy as sa
from alembic import op

from lpanel.site_names import namespace_entries

revision = "r3_1_dns"
down_revision = "0030"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Rebuild the web namespace index using the same stored-name canonicalization
    # as DNS, including names whose legacy spelling needs the fallback.
    connection = op.get_bind()
    connection.execute(sa.text("DELETE FROM site_names"))
    sites = connection.execute(
        sa.text("""
        SELECT sites.id, sites.domain, sites.aliases, sites.pending_operation,
               accounts.owner_user_id
        FROM sites JOIN accounts ON accounts.id = sites.account_id
    """)
    )
    insert = sa.text("""
        INSERT INTO site_names (site_id, owner_user_id, kind, name)
        VALUES (:site_id, :owner_id, :kind, :name)
    """)
    for site_id, domain, aliases, pending, owner_id in sites:
        entries = namespace_entries(
            domain, json.loads(aliases), json.loads(pending) if pending else None
        )
        connection.execute(
            insert,
            [
                {"site_id": site_id, "owner_id": owner_id, "kind": kind, "name": name}
                for kind, name in entries
            ],
        )

    op.create_table(
        "dns_zones",
        sa.Column("domain", sa.String(), primary_key=True),
        sa.Column("site_id", sa.Integer(), nullable=False),
        sa.Column("account_id", sa.Integer(), nullable=False),
        sa.Column("owner_user_id", sa.Integer(), nullable=False),
        sa.Column("records", sa.JSON(), nullable=False),
        sa.Column("nameservers", sa.JSON(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("published_revision", sa.Integer(), nullable=False),
        sa.Column("published", sa.JSON(none_as_null=True)),
        sa.Column("retiring", sa.Boolean(), nullable=False),
        sa.Column("failed", sa.Boolean(), nullable=False),
        sa.Column("retry_at", sa.Float(), nullable=False),
        sa.Column("boot_id", sa.String(), nullable=True),
        sa.Column("deadline_ns", sa.Integer(), nullable=False),
    )
    op.create_index("ix_dns_zones_owner_user_id", "dns_zones", ["owner_user_id"])


def downgrade() -> None:
    op.drop_table("dns_zones")
