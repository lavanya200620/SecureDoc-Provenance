import { useState, type ChangeEvent, type FormEvent } from "react";
import { ApiError, authApi } from "../services/api";
import { validateIndianPhone } from "../utils/phoneValidation";
import type { AuthenticatedUser } from "../types/domain";
import { PhoneInput } from "./PhoneInput";

interface Props {
  user: AuthenticatedUser;
  onUserUpdated: (updated: AuthenticatedUser) => void;
}

export function ProfileSettingsSection({ user, onUserUpdated }: Props) {
  const isAdmin = user.role === "ADMIN";

  const [fullName, setFullName] = useState(user.full_name);
  const [username, setUsername] = useState(user.username);
  const [email, setEmail] = useState(user.email || "");
  const [phone, setPhone] = useState(user.phone || "");
  const [organization, setOrganization] = useState(user.organization || "");
  const [department, setDepartment] = useState(user.department || user.vessel_or_unit || "");
  const [designation, setDesignation] = useState(user.designation || "");
  const [profilePicture, setProfilePicture] = useState<string | null>(
    user.profile_picture || null
  );

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  const [savingProfile, setSavingProfile] = useState(false);
  const [savingPassword, setSavingPassword] = useState(false);
  const [profileMsg, setProfileMsg] = useState<string | null>(null);
  const [profileErr, setProfileErr] = useState<string | null>(null);
  const [pwMsg, setPwMsg] = useState<string | null>(null);
  const [pwErr, setPwErr] = useState<string | null>(null);

  function handlePictureChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 300 * 1024) {
      setProfileErr("Profile picture must be under 300 KB.");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === "string") {
        setProfilePicture(reader.result);
      }
    };
    reader.readAsDataURL(file);
  }

  async function handleSaveProfile(e: FormEvent) {
    e.preventDefault();
    const phoneErr = validateIndianPhone(phone, false);
    if (phoneErr) {
      setProfileErr(phoneErr);
      return;
    }
    setSavingProfile(true);
    setProfileErr(null);
    setProfileMsg(null);
    try {
      const updated = isAdmin
        ? await authApi.updateAdminProfile({
            full_name: fullName,
            username,
            email: email || null,
            phone: phone || null,
            organization: organization || null,
            department: department || null,
            designation: designation || null,
            profile_picture: profilePicture,
          })
        : await authApi.updateRecipientProfile({
            full_name: fullName,
            email: email || null,
            phone: phone || null,
            department: department || null,
            designation: designation || null,
            profile_picture: profilePicture,
          });
      onUserUpdated(updated);
      setProfileMsg("Profile details updated and saved to database.");
    } catch (err) {
      setProfileErr(err instanceof ApiError ? err.message : "Failed to update profile.");
    } finally {
      setSavingProfile(false);
    }
  }

  async function handleChangePassword(e: FormEvent) {
    e.preventDefault();
    setPwErr(null);
    setPwMsg(null);
    if (newPassword !== confirmPassword) {
      setPwErr("New password and confirmation do not match.");
      return;
    }
    setSavingPassword(true);
    try {
      await authApi.changePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setPwMsg("Password updated securely.");
    } catch (err) {
      setPwErr(err instanceof ApiError ? err.message : "Failed to update password.");
    } finally {
      setSavingPassword(false);
    }
  }

  return (
    <div className="two-col">
      <section className="card stack">
        <h2>{isAdmin ? "Admin Profile & Account Details" : "My Profile & Settings"}</h2>

        <div className="profile-avatar-row">
          {profilePicture ? (
            <img src={profilePicture} alt="Profile" className="profile-avatar-img" />
          ) : (
            <div className="profile-avatar-placeholder">
              {(user?.full_name || user?.username || "U").slice(0, 2).toUpperCase()}
            </div>
          )}
          <div className="stack">
            <label className="field">
              <span>Profile Picture (PNG/JPEG/WEBP, max 300 KB)</span>
              <input type="file" accept="image/png,image/jpeg,image/webp" onChange={handlePictureChange} />
            </label>
            {profilePicture && (
              <button
                type="button"
                className="btn small secondary"
                onClick={() => setProfilePicture("")}
              >
                Remove Picture
              </button>
            )}
          </div>
        </div>

        {profileErr && <div className="alert error">{profileErr}</div>}
        {profileMsg && <div className="alert success">{profileMsg}</div>}

        <form onSubmit={handleSaveProfile} className="stack">
          <label className="field">
            <span>Full Name</span>
            <input type="text" value={fullName} onChange={(e) => setFullName(e.target.value)} required />
          </label>

          {isAdmin ? (
            <label className="field">
              <span>Username / Admin ID</span>
              <input type="text" value={username} onChange={(e) => setUsername(e.target.value)} required />
            </label>
          ) : (
            <label className="field">
              <span>Assigned Recipient ID (Read-Only)</span>
              <input type="text" value={user.recipient_code || ""} readOnly disabled />
            </label>
          )}

          <label className="field">
            <span>Email</span>
            <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
          </label>

          <PhoneInput label="Phone Number" value={phone} onChange={setPhone} />

          {isAdmin && (
            <label className="field">
              <span>Organization</span>
              <input
                type="text"
                value={organization}
                onChange={(e) => setOrganization(e.target.value)}
              />
            </label>
          )}

          <label className="field">
            <span>Department</span>
            <input type="text" value={department} onChange={(e) => setDepartment(e.target.value)} />
          </label>

          <label className="field">
            <span>Designation</span>
            <input type="text" value={designation} onChange={(e) => setDesignation(e.target.value)} />
          </label>

          <div className="info-grid">
            <div>
              <span className="label">Account Role</span>
              <div>{user.role}</div>
            </div>
            <div>
              <span className="label">Account Status</span>
              <div>{user.status}</div>
            </div>
          </div>

          <button type="submit" className="btn primary" disabled={savingProfile}>
            {savingProfile ? "Saving..." : "Save Profile Changes"}
          </button>
        </form>
      </section>

      {isAdmin ? (
        <section className="card stack">
          <h2>Security &amp; Password</h2>
          <p className="muted">
            Changing your password requires verifying your current password.
          </p>

          {pwErr && <div className="alert error">{pwErr}</div>}
          {pwMsg && <div className="alert success">{pwMsg}</div>}

          <form onSubmit={handleChangePassword} className="stack">
            <label className="field">
              <span>Current Password</span>
              <input
                type="password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                required
                autoComplete="current-password"
              />
            </label>
            <label className="field">
              <span>New Password (min 8 characters)</span>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                minLength={8}
                required
                autoComplete="new-password"
              />
            </label>
            <label className="field">
              <span>Confirm New Password</span>
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                minLength={8}
                required
                autoComplete="new-password"
              />
            </label>
            <button type="submit" className="btn primary" disabled={savingPassword}>
              {savingPassword ? "Updating..." : "Update Password"}
            </button>
          </form>
        </section>
      ) : (
        <section className="card stack">
          <h2>Account Security Policy</h2>
          <p className="muted">
            Your Recipient ID, permissions, and password are managed by your Organization Admin.
            If you need a password reset, please contact your Organization Admin.
          </p>
        </section>
      )}
    </div>
  );
}
