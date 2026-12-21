from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from lpanel.models import Job
from lpanel.site_names import stored_name

KIND = "app_store.change"


def overlaps(
    db: Session, names: set[str], *, installing_app: str | None = None
) -> bool:
    # The queue is durable and shares the site's write transaction. An install
    # reserves its name from enqueue until a successful install or removal
    # establishes newer state for that app, or the agent confirms it is unused.
    # An error can follow a host commit.
    params = case((func.json_valid(Job.params) == 1, Job.params), else_="{}")
    action = func.json_extract(params, "$.action")
    result = case((func.json_valid(Job.result) == 1, Job.result), else_="{}")
    domain_unused = func.json_extract(result, "$.domain_unused")
    rows = db.execute(
        select(
            action,
            func.json_extract(params, "$.app"),
            func.json_extract(params, "$.domain"),
            Job.status,
            domain_unused,
        )
        .where(
            Job.kind == KIND,
            (action == "install") | ((action == "remove") & (Job.status == "ok")),
        )
        .order_by(Job.id.desc())
    )
    settled: set[str] = set()
    unused: set[tuple[str, str]] = set()
    for operation, app, domain, status, confirmed_unused in rows:
        if not isinstance(app, str) or app in settled:
            continue
        if status == "ok":
            settled.add(app)
        if operation != "install" or not isinstance(domain, str):
            continue
        domain = stored_name(domain)
        if status == "failed" and confirmed_unused == 1:
            unused.add((app, domain))
            continue
        if status != "ok" and (app, domain) in unused:
            continue
        if app == installing_app and names == {domain}:
            continue
        if any(
            name == domain or name.endswith("." + domain) or domain.endswith("." + name)
            for name in names
        ):
            return True
    return False
