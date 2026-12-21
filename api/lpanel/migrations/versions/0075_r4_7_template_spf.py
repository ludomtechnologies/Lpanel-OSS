"""Store per-record DNS provenance and identify untouched built-in SPF."""

import json

import sqlalchemy as sa
from alembic import op

revision = "0075"
down_revision = "0074"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "dns_zones",
        sa.Column("record_sources", sa.JSON(), nullable=False, server_default="[]"),
    )
    connection = op.get_bind()
    after = ""
    while True:
        # Only the built-in policy can be identified from historical records.
        # Any owner save, including a save with unchanged values, takes priority.
        zones = connection.execute(
            sa.text("""
            SELECT zone.domain, zone.records FROM dns_zones AS zone
            WHERE zone.domain > :after
              AND NOT EXISTS (
                SELECT 1 FROM audit_log
                WHERE action = 'dns.change' AND target = 'dns:' || zone.domain
              )
            ORDER BY zone.domain LIMIT 500
        """),
            {"after": after},
        ).all()
        if not zones:
            break
        for domain, raw in zones:
            records = json.loads(raw)
            spf = [
                index
                for index, record in enumerate(records)
                if record["name"] == "@"
                and record["type"] == "TXT"
                and record["value"].strip().lower().split()[:1] == ["v=spf1"]
            ]
            if len(spf) == 1 and records[spf[0]] == {
                "name": "@",
                "type": "TXT",
                "ttl": 300,
                "value": "v=spf1 mx -all",
            }:
                sources: list[str | None] = [None] * len(records)
                sources[spf[0]] = "template-spf"
                connection.execute(
                    sa.text("""
                    UPDATE dns_zones SET record_sources = :sources WHERE domain = :domain
                """),
                    {"sources": json.dumps(sources), "domain": domain},
                )
        after = zones[-1].domain


def downgrade() -> None:
    op.drop_column("dns_zones", "record_sources")
