"""Index normalized hosted names and their suffixes."""

import sqlalchemy as sa
from alembic import op

from lpanel.site_names import namespace_entries

revision = "0010"
down_revision = "0009"


def upgrade() -> None:
    names = op.create_table(
        "site_names",
        sa.Column(
            "site_id",
            sa.Integer(),
            sa.ForeignKey("sites.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("kind", sa.String(), primary_key=True),
        sa.Column("name", sa.String(), primary_key=True),
        sa.Column("owner_user_id", sa.Integer(), nullable=False),
    )
    connection = op.get_bind()
    sites = sa.table(
        "sites",
        sa.column("id"),
        sa.column("account_id"),
        sa.column("domain"),
        sa.column("aliases", sa.JSON()),
        sa.column("pending_operation", sa.JSON()),
    )
    accounts = sa.table("accounts", sa.column("id"), sa.column("owner_user_id"))
    query = sa.select(
        sites.c.id,
        sites.c.domain,
        sites.c.aliases,
        sites.c.pending_operation,
        accounts.c.owner_user_id,
    ).join(accounts, accounts.c.id == sites.c.account_id)
    for site_id, domain, aliases, pending, owner_id in connection.execute(query):
        connection.execute(
            names.insert(),
            [
                {
                    "site_id": site_id,
                    "owner_user_id": owner_id,
                    "kind": kind,
                    "name": name,
                }
                for kind, name in namespace_entries(domain, aliases, pending)
            ],
        )
    op.create_index(
        "ix_site_names_lookup",
        "site_names",
        ["kind", "name", "owner_user_id", "site_id"],
    )


def downgrade() -> None:
    op.drop_table("site_names")
