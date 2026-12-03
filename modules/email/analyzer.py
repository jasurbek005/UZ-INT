import dns.resolver
import dns.exception

from email_validator import (
    validate_email,
    EmailNotValidError
)

DISPOSABLE_DOMAINS = {
    "mailinator.com",
    "yopmail.com",
    "guerrillamail.com",
    "tempmail.com",
    "10minutemail.com",
}


def dns_lookup(domain, record_type):
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2
    resolver.lifetime = 4

    try:
        records = resolver.resolve(domain, record_type)

        if record_type == "TXT":
            values = [
                b"".join(record.strings).decode(
                    "utf-8", errors="replace"
                )
                for record in records
            ]
        else:
            values = [
                record.to_text()
                for record in records
            ]

        return {
            "status": "OK",
            "records": values
        }

    except dns.resolver.NXDOMAIN:
        status = "NXDOMAIN"

    except dns.resolver.NoAnswer:
        status = "NO_RECORD"

    except dns.exception.Timeout:
        status = "TIMEOUT"

    except dns.exception.DNSException:
        status = "DNS_ERROR"

    return {
        "status": status,
        "records": []
    }


def analyze_email(raw_email: str) -> dict:

    if len(raw_email) > 254:
        return {"error": "Email manzili juda uzun."}

    try:
        validated = validate_email(
            raw_email.strip(),
            check_deliverability=False
        )

    except EmailNotValidError:
        return {"error": "Email formati noto'g'ri."}

    domain = validated.ascii_domain.lower()

    mx = dns_lookup(domain, "MX")
    txt = dns_lookup(domain, "TXT")
    dmarc = dns_lookup(
        "_dmarc." + domain,
        "TXT"
    )

    spf_records = [
        value for value in txt["records"]
        if value.lower().startswith("v=spf1")
    ]

    dmarc_records = [
        value for value in dmarc["records"]
        if value.lower().startswith("v=dmarc1")
    ]

    warnings = []

    if mx["status"] == "NO_RECORD":
        warnings.append("MX yozuvi topilmadi.")

    if mx["status"] == "NXDOMAIN":
        warnings.append("Domen DNS tizimida topilmadi.")

    if mx["status"] == "OK" and "0 ." in mx["records"]:
        warnings.append("Domen email qabul qilmasligini bildirgan.")

    if not spf_records and txt["status"] in {
        "OK", "NO_RECORD"
    }:
        warnings.append("SPF yozuvi topilmadi.")

    if not dmarc_records and dmarc["status"] in {
        "OK", "NO_RECORD", "NXDOMAIN"
    }:
        warnings.append("DMARC yozuvi topilmadi.")

    disposable = domain in DISPOSABLE_DOMAINS

    if disposable:
        warnings.append("Vaqtinchalik email xizmati.")

    for name, result in [
        ("MX", mx),
        ("TXT", txt),
        ("DMARC", dmarc)
    ]:
        if result["status"] in {
            "TIMEOUT", "DNS_ERROR"
        }:
            warnings.append(
                f"{name} tekshiruvi yakunlanmadi."
            )

    return {
        "valid": True,
        "email": validated.normalized,
        "domain": domain,
        "mx_status": mx["status"],
        "mx_records": mx["records"],
        "spf_status": txt["status"],
        "spf_records": spf_records,
        "dmarc_status": dmarc["status"],
        "dmarc_records": dmarc_records,
        "disposable_list_match": disposable,
        "warnings": warnings,
    }
