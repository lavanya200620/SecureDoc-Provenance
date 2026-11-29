import { useState, type FormEvent } from "react";
import { ApiError, adminApi } from "../../services/api";
import type { IndustryType, OrganizationSetting } from "../../types/domain";

const INDUSTRIES: IndustryType[] = [
  "Government",
  "Defence",
  "Healthcare",
  "Education",
  "Banking",
  "Corporate",
  "Legal",
  "Research",
  "Custom",
];

interface Props {
  org: OrganizationSetting;
  onSaved: (updated: OrganizationSetting) => void;
  onSkipOrBack?: () => void;
}

export function IndustrySetupPage({ org, onSaved, onSkipOrBack }: Props) {
  const [organizationName, setOrganizationName] = useState(org.organization_name);
  const [industryType, setIndustryType] = useState<IndustryType>(org.industry_type);
  const [customIndustryName, setCustomIndustryName] = useState(org.custom_industry_name || "");
  const [organizationType, setOrganizationType] = useState(org.organization_type || "");
  const [department, setDepartment] = useState(org.department || "");
  const [categoriesText, setCategoriesText] = useState((org.categories || []).join(", "));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  function handleSelectIndustry(nextIndustry: IndustryType) {
    setIndustryType(nextIndustry);
    const preset = org.industry_presets[nextIndustry] || [];
    if (preset.length > 0) {
      setCategoriesText(preset.join(", "));
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setSaving(true);
    try {
      const categories = categoriesText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const updated = await adminApi.updateOrganization({
        organization_name: organizationName.trim(),
        industry_type: industryType,
        custom_industry_name: industryType === "Custom" ? customIndustryName.trim() : null,
        organization_type: organizationType.trim() || null,
        department: department.trim() || null,
        categories,
      });
      setNotice("Organization and industry settings saved.");
      onSaved(updated);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to save organization settings.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="card setup-card">
      <div className="section-header">
        <div>
          <h2>Industry &amp; Organization Setup</h2>
          <p className="muted">
            Configure your organization profile and select your industry to tailor document
            categories across ProvenanceGuard.
          </p>
        </div>
        {onSkipOrBack && (
          <button type="button" className="btn secondary" onClick={onSkipOrBack}>
            Back to Dashboard
          </button>
        )}
      </div>

      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert success">{notice}</div>}

      <form onSubmit={handleSubmit} className="stack">
        <label className="field">
          <span>Organization Name</span>
          <input
            type="text"
            value={organizationName}
            onChange={(e) => setOrganizationName(e.target.value)}
            placeholder="e.g., Acme Healthcare Network"
            required
          />
        </label>

        <div className="grid-two">
          <label className="field">
            <span>Organization Type</span>
            <input
              type="text"
              value={organizationType}
              onChange={(e) => setOrganizationType(e.target.value)}
              placeholder="e.g., Private Enterprise, Government Agency"
            />
          </label>
          <label className="field">
            <span>Primary Department</span>
            <input
              type="text"
              value={department}
              onChange={(e) => setDepartment(e.target.value)}
              placeholder="e.g., Information Security"
            />
          </label>
        </div>

        <div className="field">
          <span>Select Industry</span>
          <div className="industry-grid">
            {INDUSTRIES.map((ind) => (
              <button
                key={ind}
                type="button"
                className={`industry-chip ${industryType === ind ? "active" : ""}`}
                onClick={() => handleSelectIndustry(ind)}
              >
                {ind}
              </button>
            ))}
          </div>
        </div>

        {industryType === "Custom" && (
          <label className="field">
            <span>Custom Industry Name</span>
            <input
              type="text"
              value={customIndustryName}
              onChange={(e) => setCustomIndustryName(e.target.value)}
              placeholder="e.g., Energy & Utilities"
              required
            />
          </label>
        )}

        <label className="field">
          <span>Document Categories (comma-separated)</span>
          <input
            type="text"
            value={categoriesText}
            onChange={(e) => setCategoriesText(e.target.value)}
            placeholder="Policy, Contract, Audit Report, Other"
            required
          />
          <span className="muted small">
            Categories appear in document upload forms and dashboard analytics.
          </span>
        </label>

        <div className="inline-actions">
          <button type="submit" className="btn primary" disabled={saving}>
            {saving ? "Saving Configuration..." : "Save & Continue to Dashboard"}
          </button>
        </div>
      </form>
    </section>
  );
}
