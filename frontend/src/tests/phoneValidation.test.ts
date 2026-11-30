import { describe, expect, it } from "vitest";
import { sanitizeIndianPhoneInput, validateIndianPhone } from "../utils/phoneValidation";

describe("Indian Mobile Phone Validation", () => {
  it("accepts valid 10-digit Indian mobile numbers starting with 6-9", () => {
    expect(validateIndianPhone("9876543210")).toBeNull();
    expect(validateIndianPhone("8123456789")).toBeNull();
    expect(validateIndianPhone("7000000001")).toBeNull();
    expect(validateIndianPhone("6999999999")).toBeNull();
  });

  it("allows empty optional phone fields and rejects empty when required", () => {
    expect(validateIndianPhone("", false)).toBeNull();
    expect(validateIndianPhone(null, false)).toBeNull();
    expect(validateIndianPhone("", true)).toBe("Phone number must contain exactly 10 digits.");
  });

  it("rejects 9-digit, 11-digit, invalid prefix, alphabetic, and special-char inputs", () => {
    expect(validateIndianPhone("987654321")).toBe("Phone number must contain exactly 10 digits.");
    expect(validateIndianPhone("98765432101")).toBe(
      "Phone number must contain exactly 10 digits."
    );
    expect(validateIndianPhone("1234567890")).toBe(
      "Enter a valid 10-digit Indian mobile number."
    );
    expect(validateIndianPhone("98765abc10")).toBe(
      "Phone number must contain exactly 10 digits."
    );
    expect(validateIndianPhone("98765@3210")).toBe(
      "Phone number must contain exactly 10 digits."
    );
  });

  it("sanitizes pasted or typed non-numeric characters and caps at 10 digits", () => {
    expect(sanitizeIndianPhoneInput("+91 98765-43210")).toBe("9198765432");
    expect(sanitizeIndianPhoneInput("98765abc10999")).toBe("9876510999");
  });
});
