import re


MAX_IDENTIFIER_LENGTH = 128

_IDENTIFIER_PATTERN = re.compile(
    r"[A-Za-z0-9_.-]{1,128}"
)


def valid_identifier(value: object) -> bool:
    return (
        type(value) is str
        and len(value) <= MAX_IDENTIFIER_LENGTH
        and _IDENTIFIER_PATTERN.fullmatch(value) is not None
    )
