from datetime import datetime, timezone

from security.policies.identifiers import valid_identifier


def require_identifier(value: object, field: str) -> None:
    if not valid_identifier(value):
        raise ValueError(f"Invalid {field}")


def require_utc_datetime(
    value: object,
    field: str,
) -> None:
    if type(value) is not datetime:
        raise ValueError(f"Invalid {field}")

    if value.tzinfo is not timezone.utc:
        raise ValueError(f"{field} must use UTC")

    if value.fold != 0:
        raise ValueError(f"Invalid {field} fold")


def require_enum(
    value: object,
    enum_type: type,
    field: str,
) -> None:
    if type(value) is not enum_type:
        raise ValueError(f"Invalid {field}")
