"""Export the live API schema used by the web apps."""

import json

from lpanel.main import create_app

if __name__ == "__main__":
    schema = create_app().openapi()
    for method, path in (
        ("get", "/api/admin/orders"),
        ("post", "/api/admin/orders/{id}/approve"),
        ("post", "/api/admin/orders/{id}/reject"),
        ("get", "/api/client/upgrade-options"),
        ("post", "/api/client/orders/upgrade"),
        ("post", "/api/client/orders/replacement"),
    ):
        if method not in schema["paths"].get(path, {}):
            raise SystemExit(f"Missing live OpenAPI operation: {method.upper()} {path}")
    print(json.dumps(schema))
