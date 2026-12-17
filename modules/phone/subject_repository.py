"""Offline subject repository using isolated SQLite storage."""

import sqlite3

from datetime import datetime, timezone

from modules.phone.models import (
    PhoneSubject,
    VerificationStatus,
)

from modules.phone.subject_schema import SUBJECT_SCHEMA

from modules.phone.validation import (
    require_identifier,
    require_utc_datetime,
)


class SubjectRepositoryError(Exception):
    """Base repository failure."""


class InvalidSubjectError(SubjectRepositoryError):
    """Invalid repository input."""


class DuplicateSubjectError(SubjectRepositoryError):
    """Subject already exists."""


class SubjectNotFoundError(SubjectRepositoryError):
    """Subject does not exist."""


class InvalidTransitionError(SubjectRepositoryError):
    """Subject lifecycle transition is prohibited."""


class RepositoryIntegrityError(SubjectRepositoryError):
    """Storage or record integrity failure."""


class RepositoryClosedError(SubjectRepositoryError):
    """Repository has been closed."""


class SubjectRepository:
    """Offline repository for synthetic subject records.

    This class does not authenticate callers or establish
    real-world ownership.

    Concurrent access is outside the supported scope.
    """

    def __init__(self) -> None:
        self._closed = False
        self._quarantined = False

        try:
            self._conn = sqlite3.connect(":memory:")
        except sqlite3.Error:
            raise RepositoryIntegrityError(
                "Repository initialization failed"
            ) from None

        try:
            self._conn.execute(
                "PRAGMA foreign_keys = ON"
            )

            self._conn.executescript(
                SUBJECT_SCHEMA
            )

        except sqlite3.Error:
            self._quarantine()

            raise RepositoryIntegrityError(
                "Repository initialization failed"
            ) from None

    @staticmethod
    def _now() -> datetime:
        return datetime.now(timezone.utc)

    def _ensure_open(self) -> None:
        if self._closed or self._quarantined:
            raise RepositoryClosedError(
                "Repository is closed"
            )

    def _quarantine(self) -> None:
        """Permanently disable access to uncertain storage."""

        self._quarantined = True

        try:
            self.close()

        except RepositoryIntegrityError:
            # Physical cleanup may fail.
            # Logical access must remain disabled.
            pass

    def _recover_failed_transaction(self) -> None:
        """Quarantine storage if rollback cannot be confirmed."""

        try:
            transaction_active = self._conn.in_transaction

        except sqlite3.Error:
            self._quarantine()
            return

        if transaction_active:
            self._quarantine()

    @staticmethod
    def _validate_identifier(
        value: str,
    ) -> None:

        try:
            require_identifier(
                value,
                "identifier",
            )
        except (TypeError, ValueError):
            raise InvalidSubjectError(
                "Invalid subject input"
            ) from None

    def _validated_now(self) -> datetime:
        try:
            now = self._now()

            require_utc_datetime(
                now,
                "repository_clock",
            )

            return now

        except (
            TypeError,
            ValueError,
            OverflowError,
            OSError,
            RuntimeError,
        ):
            raise RepositoryIntegrityError(
                "Repository clock failure"
            ) from None

    @staticmethod
    def _encode_timestamp(
        value: datetime,
    ) -> str:

        require_utc_datetime(
            value,
            "verified_at",
        )

        return value.isoformat(
            timespec="microseconds"
        )

    def _decode_row(
        self,
        row: tuple,
    ) -> PhoneSubject:

        try:
            (
                subject_id,
                owner_id,
                status,
                encoded_time,
            ) = row

            verified_at = None

            if encoded_time is not None:

                if type(encoded_time) is not str:
                    raise ValueError

                verified_at = datetime.fromisoformat(
                    encoded_time
                )

                require_utc_datetime(
                    verified_at,
                    "verified_at",
                )

                if (
                    self._encode_timestamp(verified_at)
                    != encoded_time
                ):
                    raise ValueError

                if verified_at > self._validated_now():
                    raise ValueError

            return PhoneSubject(
                subject_id=subject_id,
                owner_id=owner_id,
                verification_status=VerificationStatus(
                    status
                ),
                verified_at=verified_at,
            )

        except (
            TypeError,
            ValueError,
            OverflowError,
        ):
            raise RepositoryIntegrityError(
                "Stored subject integrity failure"
            ) from None

    def get(
        self,
        subject_id: str,
    ) -> PhoneSubject | None:

        self._ensure_open()
        self._validate_identifier(subject_id)

        try:
            row = self._conn.execute(
                """
                SELECT
                    subject_id,
                    owner_id,
                    verification_status,
                    verified_at
                FROM phone_subjects
                WHERE subject_id = ?
                """,
                (subject_id,),
            ).fetchone()

        except sqlite3.Error:
            raise RepositoryIntegrityError(
                "Repository read failed"
            ) from None

        if row is None:
            return None

        subject = self._decode_row(row)

        if subject.subject_id != subject_id:
            raise RepositoryIntegrityError(
                "Stored subject integrity failure"
            )

        return subject

    def create_pending(
        self,
        subject_id: str,
        owner_id: str,
    ) -> PhoneSubject:

        self._ensure_open()

        self._validate_identifier(subject_id)
        self._validate_identifier(owner_id)

        subject = PhoneSubject(
            subject_id=subject_id,
            owner_id=owner_id,
            verification_status=VerificationStatus.PENDING,
        )

        try:
            with self._conn:

                self._conn.execute(
                    "BEGIN IMMEDIATE"
                )

                if self.get(subject_id) is not None:
                    raise DuplicateSubjectError(
                        "Subject already exists"
                    )

                self._conn.execute(
                    """
                    INSERT INTO phone_subjects (
                        subject_id,
                        owner_id,
                        verification_status,
                        verified_at
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        subject.subject_id,
                        subject.owner_id,
                        subject.verification_status.value,
                        None,
                    ),
                )

                stored = self.get(subject_id)

                if stored != subject:
                    raise RepositoryIntegrityError(
                        "Repository write verification failed"
                    )

        except sqlite3.Error:
            self._recover_failed_transaction()

            raise RepositoryIntegrityError(
                "Repository write failed"
            ) from None

        return subject

    def mark_verified(
        self,
        subject_id: str,
    ) -> PhoneSubject:

        self._ensure_open()
        self._validate_identifier(subject_id)

        try:
            with self._conn:

                self._conn.execute(
                    "BEGIN IMMEDIATE"
                )

                current = self.get(subject_id)

                if current is None:
                    raise SubjectNotFoundError(
                        "Subject not found"
                    )

                if (
                    current.verification_status
                    is not VerificationStatus.PENDING
                ):
                    raise InvalidTransitionError(
                        "Invalid subject transition"
                    )

                now = self._validated_now()

                expected = PhoneSubject(
                    subject_id=current.subject_id,
                    owner_id=current.owner_id,
                    verification_status=(
                        VerificationStatus.VERIFIED
                    ),
                    verified_at=now,
                )

                cursor = self._conn.execute(
                    """
                    UPDATE phone_subjects
                    SET
                        verification_status = ?,
                        verified_at = ?
                    WHERE subject_id = ?
                    AND verification_status = ?
                    """,
                    (
                        VerificationStatus.VERIFIED.value,
                        self._encode_timestamp(now),
                        subject_id,
                        VerificationStatus.PENDING.value,
                    ),
                )

                if cursor.rowcount != 1:
                    raise RepositoryIntegrityError(
                        "Repository transition failed"
                    )

                stored = self.get(subject_id)

                if stored != expected:
                    raise RepositoryIntegrityError(
                        "Repository write verification failed"
                    )

        except sqlite3.Error:
            self._recover_failed_transaction()

            raise RepositoryIntegrityError(
                "Repository write failed"
            ) from None

        return expected

    def revoke(
        self,
        subject_id: str,
    ) -> PhoneSubject:

        self._ensure_open()
        self._validate_identifier(subject_id)

        try:
            with self._conn:

                self._conn.execute(
                    "BEGIN IMMEDIATE"
                )

                current = self.get(subject_id)

                if current is None:
                    raise SubjectNotFoundError(
                        "Subject not found"
                    )

                if current.verification_status not in (
                    VerificationStatus.PENDING,
                    VerificationStatus.VERIFIED,
                ):
                    raise InvalidTransitionError(
                        "Invalid subject transition"
                    )

                expected = PhoneSubject(
                    subject_id=current.subject_id,
                    owner_id=current.owner_id,
                    verification_status=(
                        VerificationStatus.REVOKED
                    ),
                    verified_at=current.verified_at,
                )

                cursor = self._conn.execute(
                    """
                    UPDATE phone_subjects
                    SET verification_status = ?
                    WHERE subject_id = ?
                    AND verification_status = ?
                    """,
                    (
                        VerificationStatus.REVOKED.value,
                        subject_id,
                        current.verification_status.value,
                    ),
                )

                if cursor.rowcount != 1:
                    raise RepositoryIntegrityError(
                        "Repository transition failed"
                    )

                stored = self.get(subject_id)

                if stored != expected:
                    raise RepositoryIntegrityError(
                        "Repository write verification failed"
                    )

        except sqlite3.Error:
            self._recover_failed_transaction()

            raise RepositoryIntegrityError(
                "Repository write failed"
            ) from None

        return expected

    def close(self) -> None:

        if self._closed:
            return

        try:
            self._conn.close()

        except sqlite3.Error:
            raise RepositoryIntegrityError(
                "Repository closure failed"
            ) from None

        self._closed = True
