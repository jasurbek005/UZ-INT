import hashlib
import hmac
import json
import re

from dataclasses import asdict, replace
from datetime import datetime, timezone
from threading import Lock

from security.audit.models import (
    AuditAction,
    AuditOutcome,
    AuditRecord,
)


class AuditEngine:

    GENESIS_HASH = "0" * 64
    MAX_RECORDS = 10000

    def __init__(self):
        self._records: list[AuditRecord] = []
        self._lock = Lock()

    @staticmethod
    def _valid_identifier(value: str) -> bool:
        return (
            isinstance(value, str)
            and re.fullmatch(
                r"[A-Za-z0-9_.-]{1,128}", value
            ) is not None
        )

    @staticmethod
    def _calculate_hash(record: AuditRecord) -> str:
        payload = asdict(record)
        payload.pop("record_hash")

        encoded = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")

        return hashlib.sha256(encoded).hexdigest()

    def append(
        self,
        principal_id: str,
        asset_id: str,
        action: AuditAction,
        outcome: AuditOutcome,
    ) -> AuditRecord:

        if not self._valid_identifier(principal_id):
            raise ValueError("Invalid principal ID")

        if not self._valid_identifier(asset_id):
            raise ValueError("Invalid asset ID")

        if not isinstance(action, AuditAction):
            raise ValueError("Invalid audit action")

        if not isinstance(outcome, AuditOutcome):
            raise ValueError("Invalid audit outcome")

        with self._lock:

            if len(self._records) >= self.MAX_RECORDS:
                raise ValueError("Audit capacity exceeded")

            previous_hash = (
                self._records[-1].record_hash
                if self._records
                else self.GENESIS_HASH
            )

            record = AuditRecord(
                sequence=len(self._records) + 1,
                timestamp=datetime.now(
                    timezone.utc
                ).isoformat(),
                principal_id=principal_id,
                asset_id=asset_id,
                action=action,
                outcome=outcome,
                previous_hash=previous_hash,
                record_hash="",
            )

            record = replace(
                record,
                record_hash=self._calculate_hash(record),
            )

            self._records.append(record)

            return record

    def records(self) -> tuple[AuditRecord, ...]:
        with self._lock:
            return tuple(self._records)

    @classmethod
    def verify_chain(
        cls,
        records: tuple[AuditRecord, ...],
    ) -> bool:

        if not isinstance(records, tuple):
            return False

        previous_hash = cls.GENESIS_HASH

        for sequence, record in enumerate(records, 1):

            if not isinstance(record, AuditRecord):
                return False

            if type(record.sequence) is not int:
                return False

            if record.sequence != sequence:
                return False

            if record.previous_hash != previous_hash:
                return False

            if not cls._valid_identifier(record.principal_id):
                return False

            if not cls._valid_identifier(record.asset_id):
                return False

            if not isinstance(record.action, AuditAction):
                return False

            if not isinstance(record.outcome, AuditOutcome):
                return False

            try:
                timestamp = datetime.fromisoformat(
                    record.timestamp
                )

                if timestamp.utcoffset() is None:
                    return False

                expected = cls._calculate_hash(record)

                if not hmac.compare_digest(
                    expected, record.record_hash
                ):
                    return False

            except (TypeError, ValueError, OverflowError):
                return False

            previous_hash = record.record_hash

        return True
