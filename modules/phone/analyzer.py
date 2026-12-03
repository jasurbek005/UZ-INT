import phonenumbers

from phonenumbers import carrier, geocoder, timezone
from phonenumbers import PhoneNumberFormat, PhoneNumberType


def analyze_phone(raw_number: str) -> dict:

    raw_number = raw_number.strip()

    if not raw_number.startswith("+"):
        raw_number = "+" + raw_number

    try:
        number = phonenumbers.parse(raw_number, None)

    except phonenumbers.NumberParseException:
        return {"error": "Telefon raqami formati noto'g'ri."}

    if not phonenumbers.is_valid_number(number):
        return {"error": "Telefon raqami valid emas."}

    types = {
        PhoneNumberType.MOBILE: "Mobil",
        PhoneNumberType.FIXED_LINE: "Statsionar",
        PhoneNumberType.FIXED_LINE_OR_MOBILE: "Mobil yoki statsionar",
        PhoneNumberType.VOIP: "VoIP",
        PhoneNumberType.TOLL_FREE: "Bepul xizmat raqami",
    }

    return {
        "valid": True,
        "country": geocoder.description_for_number(
            number, "en"
        ) or "Noma'lum",

        "region": phonenumbers.region_code_for_number(
            number
        ),

        "carrier": carrier.name_for_number(
            number, "en"
        ) or "Noma'lum",

        "country_code": f"+{number.country_code}",

        "type": types.get(
            phonenumbers.number_type(number),
            "Boshqa"
        ),

        "international": phonenumbers.format_number(
            number,
            PhoneNumberFormat.INTERNATIONAL
        ),

        "national": phonenumbers.format_number(
            number,
            PhoneNumberFormat.NATIONAL
        ),

        "e164": phonenumbers.format_number(
            number,
            PhoneNumberFormat.E164
        ),

        "timezone": ", ".join(
            timezone.time_zones_for_number(number)
        ),
    }
