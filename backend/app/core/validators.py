import re

INDIAN_MOBILE_REGEX = re.compile(r"^[6-9][0-9]{9}$")


def validate_indian_mobile(value: str | None) -> str | None:
    """Validate optional Indian 10-digit mobile numbers starting with 6-9."""
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if not cleaned.isdigit() or len(cleaned) != 10:
        raise ValueError("Phone number must contain exactly 10 digits.")
    if not INDIAN_MOBILE_REGEX.match(cleaned):
        raise ValueError("Enter a valid 10-digit Indian mobile number.")
    return cleaned
