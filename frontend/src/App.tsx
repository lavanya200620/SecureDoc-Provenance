import { Capacitor, registerPlugin } from "@capacitor/core";
import { useCallback, useEffect, useState } from "react";
import { BrandLogo } from "./components/BrandLogo";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { AdminDashboardPage } from "./features/admin/AdminDashboardPage";
import { DocumentDetailPage } from "./features/admin/DocumentDetailPage";
import { SuperAdminDashboardPage } from "./features/admin/SuperAdminDashboardPage";
import { LoginPortalPage } from "./features/auth/LoginPortalPage";
import { OfficerLoginPage } from "./features/auth/OfficerLoginPage";
import { RecipientEnrollPage } from "./features/auth/RecipientEnrollPage";
import { RecipientLoginPage } from "./features/auth/RecipientLoginPage";
import { WelcomePage } from "./features/auth/WelcomePage";
import { WebLandingPage } from "./features/marketing/WebLandingPage";
import { RecipientDashboardPage } from "./features/recipient/RecipientDashboardPage";
import { ApiError, authApi } from "./services/api";
import {
  clearAuthSession,
  getOrCreateDeviceIdentifier,
  getStoredToken,
  getStoredUser,
  isExplicitlyLoggedOut,
  isValidStoredUser,
  saveAuthSession,
  setExplicitlyLoggedOut,
} from "./services/authStorage";
import { subscribeNetworkStatus } from "./services/networkStatus";
import { offlineAuth } from "./services/offlineAuth";
import type { AuthenticatedUser, TokenResponse } from "./types/domain";

const AppLifecycle = registerPlugin<{ exitApp(): Promise<void> }>("AppLifecycle");

const LAST_PATH_KEY = "pg_last_path";

function normalizeInitialPath(): string {
  const raw = window.location.pathname || "/";
  if (raw === "/index.html") return "/";
  if (
    Capacitor.isNativePlatform() &&
    raw === "/" &&
    getStoredToken() &&
    isValidStoredUser(getStoredUser())
  ) {
    const saved = sessionStorage.getItem(LAST_PATH_KEY);
    if (saved && saved !== "/") return saved;
  }
  return raw;
}

function defaultRouteForUser(user: AuthenticatedUser | null): string {
  if (!user) return "/login/officer";
  if (user.role === "SUPER_ADMIN") return "/super-admin";
  return user.role === "ADMIN" ? "/admin" : "/recipient";
}

export function App() {
  const [isOnline, setIsOnline] = useState<boolean>(navigator.onLine);
  const [user, setUser] = useState<AuthenticatedUser | null>(() =>
    isExplicitlyLoggedOut() ? null : getStoredUser()
  );
  const [checkingSession, setCheckingSession] = useState<boolean>(
    () => !isExplicitlyLoggedOut() && Boolean(getStoredToken())
  );
  const [path, setPath] = useState<string>(() => normalizeInitialPath());
  const [confirmLogoutOpen, setConfirmLogoutOpen] = useState(false);
  const [confirmExitOpen, setConfirmExitOpen] = useState(false);
  const [authNotice, setAuthNotice] = useState<string | null>(null);

  const navigate = useCallback((nextPath: string, options?: { replace?: boolean }) => {
    const clean = nextPath === "/index.html" ? "/" : nextPath;
    if (window.location.pathname !== clean) {
      if (options?.replace) {
        window.history.replaceState(null, "", clean);
      } else {
        window.history.pushState(null, "", clean);
      }
    }
    try {
      sessionStorage.setItem(LAST_PATH_KEY, clean);
    } catch {
      // Ignore storage quota errors
    }
    setPath(clean);
  }, []);

  useEffect(() => {
    const onPopState = () => setPath(window.location.pathname);
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    return subscribeNetworkStatus(setIsOnline);
  }, []);

  useEffect(() => {
    if (isExplicitlyLoggedOut()) {
      clearAuthSession();
      setUser(null);
      setCheckingSession(false);
      return;
    }
    const token = getStoredToken();
    const cachedUser = getStoredUser();
    if (!token) {
      setCheckingSession(false);
      return;
    }
    authApi
      .me()
      .then((me) => {
        if (!isValidStoredUser(me)) {
          throw new ApiError("Invalid user profile received from server.", 502);
        }
        setUser(me);
        saveAuthSession(token, me);
      })
      .catch(async (err) => {
        // If server explicitly rejected (401/403), clear session and notify user.
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          await offlineAuth.lockOnLogout(cachedUser?.recipient_code);
          clearAuthSession();
          setUser(null);
          setAuthNotice("Your session has expired. Please sign in again.");
          navigate(cachedUser?.role === "RECIPIENT" ? "/login/recipient" : "/login/officer");
          return;
        }
        // Network unreachable: allow provisioned RECIPIENT offline access or preserve valid cached session without crashing.
        if (cachedUser?.role === "RECIPIENT" && cachedUser.recipient_code) {
          const check = await offlineAuth.verifyOfflineAccess(
            cachedUser.recipient_code,
            getOrCreateDeviceIdentifier()
          );
          if (check.allowed) {
            setUser(cachedUser);
            return;
          }
        }
        if (isValidStoredUser(cachedUser)) {
          setUser(cachedUser);
          return;
        }
        clearAuthSession();
        setUser(null);
      })
      .finally(() => setCheckingSession(false));
  }, [navigate]);

  async function handleAuthSuccess(session: TokenResponse) {
    setAuthNotice(null);
    saveAuthSession(session.access_token, session.user);
    if (session.user.role === "RECIPIENT") {
      await offlineAuth.bindProvisionedRecipientSession(
        session.user,
        getOrCreateDeviceIdentifier(),
        session.expires_at
      );
    }
    setUser(session.user);
    navigate(defaultRouteForUser(session.user));
  }

  function requestLogout() {
    setConfirmLogoutOpen(true);
  }

  async function confirmLogout() {
    setConfirmLogoutOpen(false);
    const previousRecCode = user?.recipient_code;
    const tokenSnapshot = getStoredToken();

    // 1. Immediately mark explicitly signed out & clear local auth state so protected dashboards stop rendering
    setExplicitlyLoggedOut(true);
    clearAuthSession();
    try {
      sessionStorage.removeItem(LAST_PATH_KEY);
      sessionStorage.removeItem("pg_admin_section");
      sessionStorage.removeItem("pg_recipient_section");
    } catch {
      // Ignore
    }
    setUser(null);
    setAuthNotice(
      "You have been signed out successfully. Your cryptographic keys and downloaded files remain intact."
    );
    navigate("/", { replace: true });

    // 2. Lock offline session & revoke server token in background without blocking logout
    void offlineAuth.lockOnLogout(previousRecCode).catch(() => undefined);
    if (tokenSnapshot) {
      void authApi.logoutWithToken(tokenSnapshot).catch(() => undefined);
    }
  }

  useEffect(() => {
    const onAndroidBack = () => {
      if (confirmLogoutOpen) {
        setConfirmLogoutOpen(false);
        return;
      }
      if (confirmExitOpen) {
        setConfirmExitOpen(false);
        return;
      }
      const childEvent = new CustomEvent("pg-close-overlay", { cancelable: true });
      const notHandled = window.dispatchEvent(childEvent);
      if (!notHandled) {
        return;
      }
      if (path.startsWith("/admin/documents/")) {
        navigate("/admin");
        return;
      }
      if (path === "/login/officer" || path === "/login/recipient" || path === "/enroll") {
        navigate("/");
        return;
      }
      if (path === "/login") {
        navigate("/");
        return;
      }
      setConfirmExitOpen(true);
    };

    window.addEventListener("pg-android-back", onAndroidBack);
    return () => window.removeEventListener("pg-android-back", onAndroidBack);
  }, [confirmExitOpen, confirmLogoutOpen, navigate, path]);

  const handleUserUpdated = useCallback((updated: AuthenticatedUser) => {
    const tok = getStoredToken();
    if (tok) {
      saveAuthSession(tok, updated);
    }
    setUser(updated);
  }, []);

  function renderRoute() {
    if (checkingSession) {
      return <section className="card">Verifying session...</section>;
    }

    // Protected route guards
    if (path === "/super-admin") {
      if (!user) return <OfficerLoginPage onSuccess={handleAuthSuccess} onNavigate={navigate} />;
      if (user.role !== "SUPER_ADMIN") {
        return user.role === "ADMIN" ? (
          <AdminDashboardPage
            user={user}
            onUserUpdated={handleUserUpdated}
            onOpenDocument={(docId) => navigate(`/admin/documents/${encodeURIComponent(docId)}`)}
            onSignOut={requestLogout}
          />
        ) : (
          <RecipientDashboardPage user={user} onUserUpdated={handleUserUpdated} onSignOut={requestLogout} />
        );
      }
      return <SuperAdminDashboardPage user={user} />;
    }

    if (path.startsWith("/admin/documents/")) {
      const docId = decodeURIComponent(path.replace("/admin/documents/", ""));
      if (!user) return <OfficerLoginPage onSuccess={handleAuthSuccess} onNavigate={navigate} />;
      if (user.role === "SUPER_ADMIN") return <SuperAdminDashboardPage user={user} />;
      if (user.role !== "ADMIN") {
        return <RecipientDashboardPage user={user} onUserUpdated={handleUserUpdated} onSignOut={requestLogout} />;
      }
      return <DocumentDetailPage documentId={docId} onBack={() => navigate("/admin")} />;
    }

    if (
      path === "/admin" ||
      path === "/admin/dashboard" ||
      path === "/admin/industry" ||
      path === "/admin/organization"
    ) {
      if (!user) return <OfficerLoginPage onSuccess={handleAuthSuccess} onNavigate={navigate} />;
      if (user.role === "SUPER_ADMIN") return <SuperAdminDashboardPage user={user} />;
      if (user.role !== "ADMIN") {
        return <RecipientDashboardPage user={user} onUserUpdated={handleUserUpdated} onSignOut={requestLogout} />;
      }
      const initialSec =
        path === "/admin/industry" || path === "/admin/organization" ? "industry" : "dashboard";
      return (
        <AdminDashboardPage
          user={user}
          initialSection={initialSec}
          onUserUpdated={handleUserUpdated}
          onOpenDocument={(docId) => navigate(`/admin/documents/${encodeURIComponent(docId)}`)}
            onSignOut={requestLogout}
        />
      );
    }

    if (path === "/recipient") {
      if (!user) return <RecipientLoginPage onSuccess={handleAuthSuccess} onNavigate={navigate} />;
      if (user.role === "SUPER_ADMIN") return <SuperAdminDashboardPage user={user} />;
      if (user.role !== "RECIPIENT") {
        return (
          <AdminDashboardPage
            user={user}
            onUserUpdated={handleUserUpdated}
            onOpenDocument={(docId) => navigate(`/admin/documents/${encodeURIComponent(docId)}`)}
            onSignOut={requestLogout}
          />
        );
      }
      return <RecipientDashboardPage user={user} onUserUpdated={handleUserUpdated} onSignOut={requestLogout} />;
    }

    // Explicit login routes must ALWAYS render the login portal/forms, even if an active session exists
    if (path === "/login") {
      return (
        <LoginPortalPage
          activeRoleTab="select"
          onSelectTab={navigate}
          onSuccess={handleAuthSuccess}
        />
      );
    }
    if (path === "/login/super-admin") {
      return (
        <LoginPortalPage
          activeRoleTab="super-admin"
          onSelectTab={navigate}
          onSuccess={handleAuthSuccess}
        />
      );
    }
    if (path === "/login/officer") {
      return (
        <LoginPortalPage
          activeRoleTab="officer"
          onSelectTab={navigate}
          onSuccess={handleAuthSuccess}
        />
      );
    }
    if (path === "/login/recipient") {
      return (
        <LoginPortalPage
          activeRoleTab="recipient"
          onSelectTab={navigate}
          onSuccess={handleAuthSuccess}
        />
      );
    }
    if (path === "/enroll") {
      return <RecipientEnrollPage onSuccess={handleAuthSuccess} onNavigate={navigate} />;
    }

    if (user) {
      if (user.role === "SUPER_ADMIN") return <SuperAdminDashboardPage user={user} />;
      return user.role === "ADMIN" ? (
        <AdminDashboardPage
          user={user}
          onUserUpdated={handleUserUpdated}
          onOpenDocument={(docId) => navigate(`/admin/documents/${encodeURIComponent(docId)}`)}
          onSignOut={requestLogout}
        />
      ) : (
        <RecipientDashboardPage user={user} onUserUpdated={handleUserUpdated} onSignOut={requestLogout} />
      );
    }
    return (
      <WelcomePage
        onGetStarted={() => navigate("/login")}
        onSelectOfficer={() => navigate("/login/officer")}
        onSelectRecipient={() => navigate("/login/recipient")}
      />
    );
  }

  const showWebLanding =
    !Capacitor.isNativePlatform() &&
    (path === "/" || path === "");

  if (showWebLanding) {
    return (
      <ErrorBoundary onReset={() => navigate("/")}>
        <WebLandingPage
          authenticatedUser={user}
          onOpenDashboard={user ? () => navigate(defaultRouteForUser(user)) : undefined}
          onGetStarted={() => navigate("/login")}
          onSelectSuperAdmin={() => navigate("/login/super-admin")}
          onSelectOfficer={() => navigate("/login/officer")}
          onSelectRecipient={() => navigate("/login/recipient")}
        />
      </ErrorBoundary>
    );
  }

  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="brand-header">
          <BrandLogo size={40} />
          <div>
            <h1>ProvenanceGuard</h1>
            <p className="subtitle">VERIFY &bull; TRUST &bull; PROTECT</p>
          </div>
        </div>
        <div className="header-actions">
          <span className={`status-pill ${isOnline ? "online" : "offline"}`}>
            {isOnline ? "Online" : "Offline Mode"}
          </span>
          {user && (
            <span className="role-pill">
              {user.role === "SUPER_ADMIN"
                ? "Super Admin"
                : user.role === "ADMIN"
                ? "Organization Admin"
                : "Authorized Recipient"}
            </span>
          )}
          {user && (
            <button type="button" className="btn secondary hide-on-mobile" onClick={requestLogout}>
              Sign Out
            </button>
          )}
        </div>
      </header>

      <main className="app-main">
        {authNotice && (
          <div className="alert info" style={{ marginBottom: "0.75rem" }}>
            <span>{authNotice}</span>{" "}
            <button
              type="button"
              className="btn small secondary"
              onClick={() => setAuthNotice(null)}
            >
              Dismiss
            </button>
          </div>
        )}
        <ErrorBoundary onReset={() => navigate("/")}>{renderRoute()}</ErrorBoundary>
      </main>

      {confirmLogoutOpen && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Confirm Sign Out">
          <div className="modal-card stack">
            <h3>Sign Out of ProvenanceGuard?</h3>
            <p className="muted">
              Your active session will be signed out. Your cryptographic keys, encrypted offline
              packages, and downloaded files will remain safely stored on this device.
            </p>
            <div className="inline-actions">
              <button
                type="button"
                className="btn secondary"
                onClick={() => setConfirmLogoutOpen(false)}
              >
                Cancel
              </button>
              <button type="button" className="btn danger" onClick={() => void confirmLogout()}>
                Confirm Sign Out
              </button>
            </div>
          </div>
        </div>
      )}

      {confirmExitOpen && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Confirm Exit">
          <div className="modal-card stack">
            <h3>Exit ProvenanceGuard?</h3>
            <p className="muted">Do you want to close the application?</p>
            <div className="inline-actions">
              <button
                type="button"
                className="btn secondary"
                onClick={() => setConfirmExitOpen(false)}
              >
                Stay
              </button>
              <button
                type="button"
                className="btn primary"
                onClick={() => {
                  setConfirmExitOpen(false);
                  if (Capacitor.isNativePlatform()) {
                    void AppLifecycle.exitApp();
                  } else {
                    window.history.back();
                  }
                }}
              >
                Exit App
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
