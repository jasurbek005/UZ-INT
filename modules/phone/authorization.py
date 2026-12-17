from datetime import datetime, timedelta, timezone

from modules.phone.models import (
    ConsentDecision,
    ConsentDecisionReason,
    ConsentRecord,
    ConsentScope,
    PhoneSubject,
    VerificationStatus,
)

from modules.phone.validation import require_utc_datetime
from security.policies.identifiers import valid_identifier


MAX_CONSENT_LIFETIME = timedelta(days=30)


class ConsentAuthorizationEngine:
    """Offline consent policy evaluator.

    Records must originate from trusted application layers.
    This engine does not authenticate users or verify ownership.
    """

    @staticmethod
    def _now() -> datetime:
        return datetime.now(timezone.utc)

    @staticmethod
    def _deny(
        reason: ConsentDecisionReason,
    ) -> ConsentDecision:
        return ConsentDecision(False, reason)

    def authorize(
        self,
        requester_id: str,
        subject_id: str,
        scope: ConsentScope,
        subject: PhoneSubject,
        consent: ConsentRecord | None,
    ) -> ConsentDecision:

        reason = ConsentDecisionReason

        try:
            if not valid_identifier(requester_id):
                return self._deny(reason.INVALID_REQUEST)

            if not valid_identifier(subject_id):
                return self._deny(reason.INVALID_REQUEST)

            if type(scope) is not ConsentScope:
                return self._deny(reason.INVALID_REQUEST)

            if type(subject) is not PhoneSubject:
                return self._deny(reason.INVALID_REQUEST)

            subject.__post_init__()

            if consent is not None:
                if type(consent) is not ConsentRecord:
                    return self._deny(reason.INVALID_REQUEST)

                consent.__post_init__()

            now = self._now()
            require_utc_datetime(now, "now")

            if (
                subject.verification_status
                is not VerificationStatus.VERIFIED
            ):
                return self._deny(reason.SUBJECT_UNVERIFIED)

            if subject.verified_at is None:
                return self._deny(reason.SUBJECT_UNVERIFIED)

            if subject.verified_at > now:
                return self._deny(reason.SUBJECT_UNVERIFIED)

            if subject.subject_id != subject_id:
                return self._deny(reason.SUBJECT_MISMATCH)

            if consent is None:
                return self._deny(reason.NO_CONSENT)

            if consent.subject_id != subject_id:
                return self._deny(reason.SUBJECT_MISMATCH)

            if consent.granted_by != subject.owner_id:
                return self._deny(reason.INVALID_REQUEST)

            if consent.granted_to != requester_id:
                return self._deny(reason.GRANTEE_MISMATCH)

            if scope not in consent.scopes:
                return self._deny(reason.SCOPE_MISMATCH)

            if consent.revoked_at is not None:
                return self._deny(reason.CONSENT_REVOKED)

            if consent.created_at > now:
                return self._deny(reason.INVALID_REQUEST)

            if consent.created_at < subject.verified_at:
                return self._deny(reason.INVALID_REQUEST)

            if consent.expires_at <= now:
                return self._deny(reason.CONSENT_EXPIRED)

            lifetime = (
                consent.expires_at - consent.created_at
            )

            if lifetime > MAX_CONSENT_LIFETIME:
                return self._deny(reason.INVALID_REQUEST)

            return ConsentDecision(
                True,
                reason.AUTHORIZED,
            )

        except (
            AttributeError,
            TypeError,
            ValueError,
            OverflowError,
        ):
            return self._deny(reason.INVALID_REQUEST)
