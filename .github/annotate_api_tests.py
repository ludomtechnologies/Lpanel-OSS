"""Emit GitHub Actions annotations from a pytest xunit1 report."""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING
from xml.etree import ElementTree

if TYPE_CHECKING:
    from pytest import Item

DATA_ESCAPES = {"%": "%25", "\r": "%0D", "\n": "%0A"}
TITLE_ESCAPES = {**DATA_ESCAPES, ":": "%3A", ",": "%2C"}
NODE_ID_PROPERTY = "lpanel_nodeid"


def pytest_collection_modifyitems(items: list[Item]) -> None:
    # JUnit's file attribute points to the definition for inherited tests.
    for item in items:
        item.user_properties.append((NODE_ID_PROPERTY, item.nodeid))


def escape(text: str, replacements: dict[str, str], budget: int) -> str:
    parts: list[str] = []
    for char in text:
        part = replacements.get(char, char)
        budget -= len(part.encode("utf-8"))
        if budget < 0:
            break
        parts.append(part)
    return "".join(parts)


def annotate(title: str, message: str) -> None:
    prefix = f"::error title={escape(title, TITLE_ESCAPES, 1024)}::"
    # Include the command prefix and newline in the byte limit.
    message = escape(message, DATA_ESCAPES, 3998 - len(prefix.encode("utf-8")))
    print(f"{prefix}{message}")


def node_id(case: ElementTree.Element) -> str | None:
    property_element = case.find(f"./properties/property[@name='{NODE_ID_PROPERTY}']")
    if property_element is not None:
        return property_element.get("value")
    return None


def test_id(case: ElementTree.Element) -> str:
    return (
        node_id(case)
        or case.get("file")
        or "::".join(filter(None, (case.get("classname"), case.get("name"))))
    )


def failed_ids(report: str) -> set[str]:
    ids = set()
    for case in ElementTree.parse(report).iter("testcase"):
        if case.find("failure") is None and case.find("error") is None:
            continue
        name = node_id(case)
        if not name:
            # Collection errors have no collected test item to select.
            return set()
        ids.add(name)
    return ids


def retry(report: str, rerun: str | None = None) -> int:
    try:
        failures = failed_ids(report)
        if not failures:
            return 1
        if rerun is None:
            for name in sorted(failures):
                sys.stdout.buffer.write(name.encode("utf-8") + b"\0")
            return 0
        cases = list(ElementTree.parse(rerun).iter("testcase"))
    except (OSError, ElementTree.ParseError):
        return 1

    if {node_id(case) for case in cases} != failures or any(
        result.tag in {"failure", "error", "skipped"}
        for case in cases
        for result in case
    ):
        return 1
    prefix = "::warning title=FLAKY::"
    print(
        prefix + escape("\n".join(sorted(failures)), DATA_ESCAPES, 3998 - len(prefix))
    )
    return 0


def main(report: str) -> None:
    try:
        root = ElementTree.parse(report)
    except (OSError, ElementTree.ParseError):
        annotate("pytest failed", "Pytest did not produce a readable JUnit report.")
        return

    failures: dict[str, list[str]] = {}
    for case in root.iter("testcase"):
        title = test_id(case)
        for result in case:
            if result.tag in {"failure", "error"}:
                summary = result.get("message", "")
                lines = (result.text or "").strip().splitlines()
                # Keep the exception and final frames when pytest prints large values.
                traceback = "\n".join(line[:250] for line in lines[-12:])
                message = "\n".join(filter(None, (summary[:300], traceback)))
                failures.setdefault(title, []).append(
                    message or "Test failed without captured output."
                )
    for title, messages in list(failures.items())[:10]:
        annotate(title, "\n\n".join(messages))
    if not failures:
        annotate("pytest failed", "See the pytest output for details.")


if __name__ == "__main__":
    match sys.argv[1:]:
        case [report, "--failed-ids"]:
            sys.exit(retry(report))
        case [report, "--verify-retry", rerun]:
            sys.exit(retry(report, rerun))
        case [report]:
            main(report)
        case _:
            sys.exit("Expected a pytest JUnit report")
