"""SQLite schema for the offline phone subject repository."""

SUBJECT_SCHEMA_VERSION = 1

SUBJECT_SCHEMA = """
CREATE TABLE phone_subjects (
    subject_id TEXT PRIMARY KEY NOT NULL
        CHECK (
            length(subject_id) BETWEEN 1 AND 128
            AND instr(subject_id, char(0)) = 0
            AND subject_id NOT GLOB '*[^A-Za-z0-9_.-]*'
        ),

    owner_id TEXT NOT NULL
        CHECK (
            length(owner_id) BETWEEN 1 AND 128
            AND instr(owner_id, char(0)) = 0
            AND owner_id NOT GLOB '*[^A-Za-z0-9_.-]*'
        ),

    verification_status TEXT NOT NULL
        CHECK (
            verification_status IN (
                'pending',
                'verified',
                'revoked'
            )
        ),

    verified_at TEXT,

    CHECK (
        verified_at IS NULL
        OR (
            length(verified_at) = 32
            AND instr(verified_at, char(0)) = 0
            AND verified_at GLOB
                '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]+00:00'
        )
    ),

    CHECK (
        verification_status != 'pending'
        OR verified_at IS NULL
    ),

    CHECK (
        verification_status != 'verified'
        OR verified_at IS NOT NULL
    )
) STRICT;


CREATE TRIGGER phone_subjects_insert_guard
BEFORE INSERT ON phone_subjects
FOR EACH ROW
WHEN NEW.verification_status != 'pending'
BEGIN
    SELECT RAISE(ABORT, 'invalid initial state');
END;


CREATE TRIGGER phone_subjects_duplicate_guard
BEFORE INSERT ON phone_subjects
FOR EACH ROW
WHEN EXISTS (
    SELECT 1
    FROM phone_subjects
    WHERE subject_id = NEW.subject_id
)
BEGIN
    SELECT RAISE(ABORT, 'duplicate subject');
END;


CREATE TRIGGER phone_subjects_update_guard
BEFORE UPDATE ON phone_subjects
FOR EACH ROW
BEGIN
    SELECT CASE
        WHEN NEW.subject_id IS NOT OLD.subject_id
        THEN RAISE(ABORT, 'immutable identity')

        WHEN NEW.owner_id IS NOT OLD.owner_id
        THEN RAISE(ABORT, 'immutable ownership')

        WHEN NOT (
            (
                OLD.verification_status = 'pending'
                AND NEW.verification_status = 'verified'
                AND NEW.verified_at IS NOT NULL
            )
            OR
            (
                OLD.verification_status IN (
                    'pending',
                    'verified'
                )
                AND NEW.verification_status = 'revoked'
                AND NEW.verified_at IS OLD.verified_at
            )
        )
        THEN RAISE(ABORT, 'invalid state transition')
    END;
END;
"""
