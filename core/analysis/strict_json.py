import json
import math


MAX_JSON_DEPTH = 32
MAX_JSON_BYTES = 1024 * 1024


def _reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")

        result[key] = value

    return result


def _reject_constant(value):
    raise ValueError("Unsupported JSON constant")


def _parse_finite_float(value):
    number = float(value)

    if not math.isfinite(number):
        raise ValueError("Non-finite JSON number")

    return number


def _check_depth(text):
    stack = []
    in_string = False
    escaped = False

    for char in text:

        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False

            continue

        if char == '"':
            in_string = True

        elif char in "{[":
            stack.append(char)

            if len(stack) > MAX_JSON_DEPTH:
                raise ValueError(
                    "Maximum JSON depth exceeded"
                )

        elif char in "}]":
            expected = "{" if char == "}" else "["

            if not stack or stack[-1] != expected:
                raise ValueError("Invalid JSON structure")

            stack.pop()

    if stack or in_string:
        raise ValueError("Incomplete JSON structure")


def parse_strict_json(content: bytes):

    if not isinstance(content, bytes):
        raise ValueError("Expected bytes")

    if not content or len(content) > MAX_JSON_BYTES:
        raise ValueError("Invalid JSON document size")

    try:
        text = content.decode("utf-8")

        _check_depth(text)

        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
            parse_float=_parse_finite_float,
        )

    except (
        UnicodeDecodeError,
        ValueError,
        RecursionError,
        OverflowError,
    ) as exc:
        raise ValueError("Invalid JSON document") from exc
