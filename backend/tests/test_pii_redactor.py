import pytest
from app.guardrails.pii_redactor import redact_pii, luhn_check


def test_clean_text_unchanged():
    res = redact_pii("Explain binary search in Python with an example.")
    assert res.redacted_text == "Explain binary search in Python with an example."
    assert res.redaction_count == 0
    assert res.entities_found == []


def test_single_email_redaction():
    res = redact_pii("Contact me at anurag.dev@gmail.com for details.")
    assert res.redacted_text == "Contact me at [EMAIL_1] for details."
    assert res.entities_found == ["EMAIL"]
    assert res.redaction_count == 1


def test_multiple_emails_indexed():
    res = redact_pii("Send to a@test.com and b@test.org")
    assert res.redacted_text == "Send to [EMAIL_1] and [EMAIL_2]"
    assert res.redaction_count == 2


def test_indian_phone_plain():
    res = redact_pii("My mobile is 9876543210.")
    assert res.redacted_text == "My mobile is [PHONE_1]."


def test_indian_phone_with_country_code():
    res = redact_pii("Call +91-9123456789 or +91 8123456789")
    assert res.redacted_text == "Call [PHONE_1] or [PHONE_2]"


def test_invalid_phone_prefix_ignored():
    res = redact_pii("Order ID 1234567890 is dispatched.")
    assert res.redaction_count == 0


def test_pan_card_redaction():
    res = redact_pii("My PAN number is ABCDE1234F.")
    assert res.redacted_text == "My PAN number is [PAN_1]."
    assert "PAN" in res.entities_found


def test_lowercase_pan_not_matched():
    res = redact_pii("Word abcde1234f is not valid uppercase PAN.")
    assert res.redaction_count == 0


def test_aadhaar_with_spaces():
    res = redact_pii("Aadhaar: 2345 6789 0123")
    assert res.redacted_text == "Aadhaar: [AADHAAR_1]"


def test_aadhaar_without_spaces():
    res = redact_pii("UID is 987654321012")
    assert res.redacted_text == "UID is [AADHAAR_1]"


def test_aadhaar_starting_with_zero_or_one_ignored():
    res = redact_pii("Ref code 1234 5678 9012")
    assert res.redaction_count == 0


def test_openai_api_key_redaction():
    res = redact_pii("Use key sk-proj1234567890abcdefghij in header.")
    assert res.redacted_text == "Use key [API_KEY_1] in header."


def test_gemini_api_key_redaction():
    res = redact_pii("GEMINI_API_KEY=AIzaSyD1234567890abcdefghijklmnopqrstuv")
    assert "[API_KEY_1]" in res.redacted_text


def test_github_token_redaction():
    res = redact_pii("token: ghp_1234567890abcdefghijklmnopqrstuvwxyz")
    assert res.redacted_text == "token: [API_KEY_1]"


def test_mongodb_uri_redaction():
    res = redact_pii("Connect to mongodb+srv://admin:secret@cluster0.mongodb.net/prod")
    assert res.redacted_text == "Connect to [DB_URI_1]"


def test_valid_credit_card_luhn_redacted():
    # 4532015112830366 is a standard Luhn-valid test Visa number
    res = redact_pii("Card: 4532 0151 1283 0366")
    assert res.redacted_text == "Card: [CREDIT_CARD_1]"


def test_invalid_credit_card_luhn_ignored():
    # Fails Luhn check -> should NOT be redacted as a credit card
    res = redact_pii("Tracking: 4532 0151 1283 0367")
    assert "CREDIT_CARD" not in res.entities_found


def test_mixed_pii_and_secrets():
    text = "Email dev@site.io, PAN ABCDE1234F, key sk-1234567890abcdefghijkl"
    res = redact_pii(text)
    assert res.redacted_text == "Email [EMAIL_1], PAN [PAN_1], key [API_KEY_1]"
    assert res.redaction_count == 3
