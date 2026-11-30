import { sanitizeIndianPhoneInput, validateIndianPhone } from "../utils/phoneValidation";

interface Props {
  label?: string;
  value: string;
  onChange: (next: string) => void;
  required?: boolean;
  placeholder?: string;
  error?: string | null;
}

export function PhoneInput({
  label = "Phone Number",
  value,
  onChange,
  required = false,
  placeholder = "10-digit Indian mobile (e.g. 9876543210)",
  error,
}: Props) {
  const inlineError = error ?? (value ? validateIndianPhone(value, required) : null);

  return (
    <label className="field">
      <span>
        {label}
        {required ? " *" : ""}
      </span>
      <input
        type="tel"
        inputMode="numeric"
        maxLength={10}
        pattern="[6-9][0-9]{9}"
        value={value}
        onChange={(e) => onChange(sanitizeIndianPhoneInput(e.target.value))}
        onPaste={(e) => {
          e.preventDefault();
          const pasted = e.clipboardData.getData("text");
          onChange(sanitizeIndianPhoneInput(pasted));
        }}
        placeholder={placeholder}
        required={required}
        autoComplete="tel-national"
      />
      {inlineError && <span className="field-error small">{inlineError}</span>}
    </label>
  );
}
