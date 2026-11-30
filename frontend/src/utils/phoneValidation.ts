export const INDIAN_MOBILE_REGEX = /^[6-9][0-9]{9}$/;

export function sanitizeIndianPhoneInput(raw: string): string {
  return (raw || "").replace(/\D/g, "").slice(0, 10);
}

export function validateIndianPhone(
  phone: string | null | undefined,
  required = false
): string | null {
  const cleaned = (phone || "").trim();
  if (!cleaned) {
    return required ? "Phone number must contain exactly 10 digits." : null;
  }
  if (!/^\d+$/.test(cleaned) || cleaned.length !== 10) {
    return "Phone number must contain exactly 10 digits.";
  }
  if (!INDIAN_MOBILE_REGEX.test(cleaned)) {
    return "Enter a valid 10-digit Indian mobile number.";
  }
  return null;
}
