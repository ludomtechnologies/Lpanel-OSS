from collections.abc import Mapping
from re import fullmatch
from typing import Literal, TypeGuard

from lpanel.services.auth import Role

Area = Literal[
    "accounts",
    "apps",
    "audit",
    "backups",
    "databases",
    "dns",
    "files",
    "firewall",
    "guard",
    "identity",
    "jobs",
    "mail",
    "monitoring",
    "orders",
    "plans",
    "servers",
    "sites",
    "system",
]
Access = Literal["read", "full"]
READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_SERVICE_STATUS = "/api/admin/system/services/{service}"
_SERVICE_CONTROL = "/api/admin/system/services/{service}/{action}"
_NGINX_ACKNOWLEDGE = "/api/admin/system/services/nginx/{action}/{job_id}"

# Use resolved route templates and explicit methods. New operations require
# review before they become available to existing keys. Browser sign-in,
# app password recovery, and panel and node credential management stay session-only.
SHARED: dict[Area, tuple[str, ...]] = {
    "databases": (
        "GET POST /databases",
        "DELETE /databases/{id}",
        "POST /databases/{id}/reset-password",
    ),
    "dns": ("GET /dns/zones", "GET /dns/zones/{domain}"),
    "files": (
        "GET /files/accounts",
        "GET /files/{account_id}/download",
        "GET /files/{account_id}/entries",
        "GET /files/{account_id}/text",
        "POST /files/{account_id}/changes",
        "PUT /files/{account_id}/upload",
    ),
    "guard": (
        "GET /guard/accounts",
        "GET /guard/accounts/{id}/findings",
        "POST /guard/accounts/{id}/actions",
        "POST /guard/accounts/{id}/scan",
    ),
    "identity": ("GET /me",),
    "jobs": ("GET /jobs/{id}",),
    "mail": ("GET /mail", "GET /mail/{site_id}/usage/{local}"),
    "sites": (
        "GET POST /sites",
        "DELETE /sites/{id}",
        "PATCH /sites/{id}/php",
        "POST /sites/{id}/ssl",
    ),
}

ADMIN: dict[Area, tuple[str, ...]] = {
    "accounts": (
        "GET POST /accounts",
        "GET /accounts/disk-quota-summary",
        "GET PATCH DELETE /accounts/{id}",
        "POST /accounts/{id}/database-quota/refresh",
        "POST /accounts/{id}/suspend",
        "POST /accounts/{id}/unsuspend",
        "GET /clients",
    ),
    "apps": ("GET /apps", "PUT /apps/{app}", "GET PUT /runtime/redis"),
    "audit": ("GET /audit-log",),
    "backups": (
        "GET /backups/schedules",
        "PUT /backups/schedules/{account_id}",
        "GET PUT DELETE /backups/target",
    ),
    "databases": ("GET /databases/{id}", "POST /databases/{id}/reconcile"),
    "dns": ("GET PUT /dns/template",),
    "firewall": (
        "GET PUT /firewall",
        "POST /firewall/cancel",
        "POST /firewall/confirm",
        "POST /firewall/unban",
    ),
    "guard": ("GET PUT /guard/policy",),
    "jobs": ("GET /jobs",),
    "mail": (
        "POST /mail/accounts/{account_id}/clear",
        "POST /mail/{site_id}/authorize",
        "POST /mail/{site_id}/clear",
    ),
    "monitoring": (
        "GET /monitoring/servers",
        "GET /monitoring/servers/{server}",
        "GET /monitoring/uptime",
        "GET /monitoring/uptime/{target}/incidents",
    ),
    "orders": (
        "GET /orders",
        "POST /orders/{id}/approve",
        "POST /orders/{id}/reject",
    ),
    "plans": (
        "GET POST /plans",
        "PUT /plans/order",
        "PUT /plans/reorder",
        "GET PATCH DELETE /plans/{id}",
    ),
    "servers": ("GET /nodes", "DELETE /nodes/{node_id}"),
    "sites": (
        "GET /sites/{id}",
        "PUT /sites/domain-assignments",
        "PATCH /sites/{id}/aliases",
        "POST /sites/{id}/reconcile",
    ),
    "system": (
        "GET /license",
        "POST /license/check",
        "GET PUT /settings",
        "GET /system/info",
        "POST /system/rebuild",
        "GET /system/services/{service}",
        "POST /system/services/{service}/{action}",
        "POST /system/services/nginx/{action}/{job_id}",
        "GET POST /tools/php-versions",
        "GET /tools/phpmyadmin",
        "POST /tools/phpmyadmin/check",
        "PATCH /tools/phpmyadmin/settings",
        "POST /tools/phpmyadmin/update",
        "GET /updates",
        "POST /updates/apply",
        "POST /updates/check",
    ),
}

CLIENT: dict[Area, tuple[str, ...]] = {
    "accounts": (
        "GET /accounts",
        "GET PUT /accounts/{id}/cron-jobs",
        "POST /accounts/{id}/database-quota/refresh",
    ),
    "apps": (
        "GET /apps",
        "GET /runtimes",
        "POST /sites/{id}/appinstall",
        "GET /sites/{id}/apps",
        "POST /sites/{id}/apps/update",
        "GET /sites/{id}/runtime",
        "POST /sites/{id}/runtime/apps",
        "POST /sites/{id}/runtime/apps/{app_id}",
        "GET /sites/{id}/runtime/apps/{app_id}/logs",
        "POST DELETE /sites/{id}/runtime/redis",
        "POST /sites/{site_id}/wordpress",
    ),
    "backups": (
        "GET /backups",
        "POST /backups/{account_id}",
        "GET /backups/{account_id}/{archive_id}/download",
        "POST /backups/{account_id}/{archive_id}/restore",
    ),
    "dns": ("PUT /dns/zones/{domain}",),
    "mail": ("PUT /mail/{site_id}",),
    "monitoring": ("GET /sites/uptime", "GET /sites/{id}/uptime/incidents"),
    "orders": (
        "POST /orders/replacement",
        "POST /orders/upgrade",
        "GET /upgrade-options",
    ),
    "sites": ("GET /sites/php-versions", "GET PUT /sites/{id}/tools"),
}


def _routes(
    role: Role, role_areas: dict[Area, tuple[str, ...]]
) -> dict[tuple[str, str], Area]:
    result = {}
    for areas in (SHARED, role_areas):
        for area, entries in areas.items():
            for entry in entries:
                methods, _, path = entry.rpartition(" ")
                for method in methods.split():
                    result[method, f"/api/{role}{path}"] = area
    return result


ROUTES: dict[Role, dict[tuple[str, str], Area]] = {
    "admin": _routes("admin", ADMIN),
    "client": _routes("client", CLIENT),
}
PERMISSIONS: dict[Role, dict[Area, set[Access]]] = {"admin": {}, "client": {}}
for role, routes in ROUTES.items():
    for (method, _), area in routes.items():
        modes = PERMISSIONS[role].setdefault(area, set())
        modes.add("read" if method in READ_METHODS else "full")


def permits(granted: str | None, method: str) -> TypeGuard[Access]:
    return granted == "full" or (granted == "read" and method in READ_METHODS)


def scope_for_route(
    role: Role, method: str, template: str, path_params: Mapping[str, object]
) -> Area | None:
    if template in {_SERVICE_CONTROL, _NGINX_ACKNOWLEDGE} and (
        path_params.get("action") != "restart"
    ):
        return None
    if template in {_SERVICE_CONTROL, _SERVICE_STATUS}:
        service = path_params.get("service")
        if not isinstance(service, str) or (
            service not in {"nginx", "mariadb", "postfix"}
            and not fullmatch(r"php[0-9]+\.[0-9]+-fpm", service)
        ):
            return None
    return ROUTES[role].get((method, template))
