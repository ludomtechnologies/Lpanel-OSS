import re
from collections.abc import Iterator
from pathlib import Path

_LINE = re.compile(r"[^\r\n]*")
_NAME = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")


def _read_value(text: str, start: int) -> tuple[str, int]:
    value: list[str] = []
    quote = ""
    unquoted = False
    # Trim only unescaped whitespace at the end of an unquoted value.
    value_end = 0
    chars = iter(range(start, len(text)))
    for index in chars:
        char = text[index]
        if char == quote:
            quote = ""
        elif quote == "'":
            value.append(char)
        elif char == "\\":
            escaped_index = next(chars, None)
            if escaped_index is None:
                raise ValueError("Unterminated EnvironmentFile escape")
            escaped = text[escaped_index]
            if quote == '"':
                if escaped in '\\"$`':
                    value.append(escaped)
                elif escaped != "\n":
                    value.extend((char, escaped))
            else:
                unquoted = True
                if escaped not in "\r\n":
                    value.append(escaped)
        elif quote == '"':
            value.append(char)
        elif char in "\r\n":
            return "".join(value[:value_end]), index + 1
        elif not unquoted and char in " \t":
            continue
        elif not unquoted and char in "'\"":
            quote = char
        else:
            unquoted = True
            value.append(char)
            if char in " \t":
                continue
        value_end = len(value)
    if quote:
        raise ValueError("Unterminated EnvironmentFile quote")
    return "".join(value[:value_end]), len(text)


def read_environment_file(path: Path) -> dict[str, str]:
    """Read systemd EnvironmentFile assignments without shell expansion."""
    # Read bytes so CR inside a quoted value survives unchanged.
    return {
        key: value
        for key, value, _, _ in environment_assignments(
            path.read_bytes().decode("utf-8")
        )
    }


def environment_assignments(text: str) -> Iterator[tuple[str, str, int, int]]:
    """Yield names, values and the source span of each complete assignment."""
    if any(
        char in "\0\ufeff"
        or 0xFDD0 <= ord(char) <= 0xFDEF
        or (ord(char) & 0xFFFF) >= 0xFFFE
        for char in text
    ):
        raise ValueError("Invalid character in EnvironmentFile")

    index = 0
    while index < len(text):
        start = index
        line_match = _LINE.match(text, index)
        assert line_match is not None
        line = line_match.group().lstrip(" \t")
        index = line_match.end() + 1
        if line.startswith(("#", ";")):
            # systemd releases disagree on whether this continues the comment.
            if (len(line) - len(line.rstrip("\\"))) % 2:
                raise ValueError("Ambiguous EnvironmentFile comment continuation")
            continue
        key, separator, rest = line.partition("=")
        if not separator:
            continue
        key = key.rstrip(" \t")
        if _NAME.fullmatch(key) is None:
            raise ValueError("Invalid EnvironmentFile variable name")
        value, index = _read_value(text, line_match.end() - len(rest))
        if text[index - 1 : index + 1] == "\r\n":
            index += 1
        yield key, value, start, index
