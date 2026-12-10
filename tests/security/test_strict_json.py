import pytest

from core.analysis.strict_json import parse_strict_json


def test_valid_json():
    assert parse_strict_json(
        b'{"firewall_enabled": true}'
    ) == {"firewall_enabled": True}


def test_duplicate_keys():
    with pytest.raises(ValueError):
        parse_strict_json(
            b'{"enabled": false, "enabled": true}'
        )


def test_nested_duplicate_keys():
    with pytest.raises(ValueError):
        parse_strict_json(
            b'{"config": {"a": 1, "a": 2}}'
        )


@pytest.mark.parametrize("content", [
    b'{"value": NaN}',
    b'{"value": Infinity}',
    b'{"value": -Infinity}',
])
def test_invalid_constants(content):
    with pytest.raises(ValueError):
        parse_strict_json(content)


def test_invalid_utf8():
    with pytest.raises(ValueError):
        parse_strict_json(b'\xff\xfe')


def test_invalid_json():
    with pytest.raises(ValueError):
        parse_strict_json(b'{"enabled":')


def test_empty_input():
    with pytest.raises(ValueError):
        parse_strict_json(b'')


@pytest.mark.parametrize("content", [
    None,
    123,
    '{"enabled": true}',
    [],
    {},
])
def test_invalid_input_type(content):
    with pytest.raises(ValueError):
        parse_strict_json(content)


def test_excessive_nesting():
    content = b'[' * 10000 + b']' * 10000

    with pytest.raises(ValueError):
        parse_strict_json(content)


def test_escaped_duplicate_key():
    with pytest.raises(ValueError):
        parse_strict_json(
            b'{"a": 1, "\\u0061": 2}'
        )


def test_depth_boundary_allowed():
    from core.analysis.strict_json import MAX_JSON_DEPTH

    content = (
        b'[' * MAX_JSON_DEPTH
        + b'0'
        + b']' * MAX_JSON_DEPTH
    )

    parse_strict_json(content)


def test_depth_boundary_rejected():
    from core.analysis.strict_json import MAX_JSON_DEPTH

    depth = MAX_JSON_DEPTH + 1

    content = b'[' * depth + b'0' + b']' * depth

    with pytest.raises(ValueError):
        parse_strict_json(content)


def test_brackets_inside_string():
    content = b'{"value": "[[[{{{]]]}}}"}'

    assert parse_strict_json(content) == {
        "value": "[[[{{{]]]}}}"
    }


def test_escaped_quote_inside_string():
    import json

    original = {"value": 'text " [ { ] }'}

    content = json.dumps(original).encode()

    assert parse_strict_json(content) == original


def test_oversized_document():
    from core.analysis.strict_json import MAX_JSON_BYTES

    content = b'"' + b'a' * MAX_JSON_BYTES + b'"'

    with pytest.raises(ValueError):
        parse_strict_json(content)


@pytest.mark.parametrize("content", [
    b'{"value": 1e999}',
    b'{"value": -1e999}',
])
def test_non_finite_float(content):
    with pytest.raises(ValueError):
        parse_strict_json(content)


def test_mismatched_brackets():
    with pytest.raises(ValueError):
        parse_strict_json(b'[{]}')
