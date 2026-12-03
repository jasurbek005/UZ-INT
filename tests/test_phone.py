import pytest
import phonenumbers

from modules.phone.analyzer import analyze_phone


def example_number(region):
    number = phonenumbers.example_number(region)
    return phonenumbers.format_number(
        number,
        phonenumbers.PhoneNumberFormat.E164
    )


@pytest.mark.parametrize("region", [
    "UZ", "US", "GB", "DE", "TR",
    "RU", "KZ", "JP", "IN", "FR"
])
def test_valid_numbers(region):
    result = analyze_phone(example_number(region))
    assert result["valid"] is True
    assert result["region"] == region


@pytest.mark.parametrize("number", [
    "",
    "abc",
    "123",
    "+000000000",
    "+998",
    "+999999999999999999999"
])
def test_invalid_numbers(number):
    assert "error" in analyze_phone(number)


def test_without_plus():
    number = example_number("UZ")
    result = analyze_phone(number[1:])
    assert result["valid"] is True


def test_number_format():
    number = example_number("UZ")
    result = analyze_phone(number)
    assert result["e164"] == number


def test_country_code():
    result = analyze_phone(example_number("UZ"))
    assert result["country_code"] == "+998"


def test_timezone():
    result = analyze_phone(example_number("UZ"))
    assert "Asia/Tashkent" in result["timezone"]
