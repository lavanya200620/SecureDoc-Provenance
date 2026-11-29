import { useCallback, useEffect, useState } from "react";
import { BrandLogo } from "./components/BrandLogo";
import { AdminDashboardPage } from "./features/admin/AdminDashboardPage";
import { DocumentDetailPage } from "./features/admin/DocumentDetailPage";
import { SuperAdminDashboardPage } from "./features/admin/SuperAdminDashboardPage";
import { LoginPortalPage } from "./features/auth/LoginPortalPage";
import { OfficerLoginPage } from "./features/auth/OfficerLoginPage";
import { RecipientEnrollPage } from "./features/auth/RecipientEnrollPage";
import { RecipientLoginPage } from "./features/auth/RecipientLoginPage";
import { WelcomePage } from "./features/auth/WelcomePage";
import { RecipientDashboardPage } from "./features/recipient/RecipientDashboardPage";
import { ApiError, authApi } from "./services/api";
import {
  clearAuthSession,
  getOrCreateDeviceIdentifier,
  getStoredToken,
  getStoredUser,
  saveAuthSession,
} from "./services/authStorage";
import { subscribeNetworkStatus } from "./services/networkStatus";
import { offlineAuth } from "./services/offlineAuth";
import type { AuthenticatedUser, TokenResponse } from "./types/domain";

function defaultRouteForUser(user: AuthenticatedUser | null): string {
  if (!user) return "/login/officer";
  if (user.role === "SUPER_ADMIN") return "/super-admin";
  return user.role === "ADMIN" ? "/admin" : "/recipient";
}

export function App() {
  const [isOnline, setIsOnline] = useState<boolean>(navigator.onLine);
  const [user, setUser] = useState<AuthenticatedUser | null>(() => getStoredUser());
  const [checkingSession, setCheckingSession] = useState<boolean>(() => Boolean(getStoredToken()));
  const [path, setPath] = useState<string>(() => window.location.pathname);

  const navigate = useCallback((nextPath: string) => {
    if (window.location.pathname !== nextPath) {
      window.history.pushState(null, "", nextPath);
    }
    setPath(nextPath);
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
    const token = getStoredToken();
    const cachedUser = getStoredUser();
    if (!token) {
      setCheckingSession(false);
      return;
    }
    authApi
      .me()
      .then((me) => {
        setUser(me);
        saveAuthSession(token, me);
      })
      .catch(async (err) => {
        // If server explicitly rejected (401/403), clear session immediately.
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          await offlineAuth.lockOnLogout(cachedUser?.recipient_code);
          clearAuthSession();
          setUser(null);
          return;
        }
        // Network unreachable: allow provisioned RECIPIENT offline access only (never ADMIN).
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
        clearAuthSession();
        setUser(null);
      })
      .finally(() => setCheckingSession(false));
  }, []);

  async function handleAuthSuccess(session: TokenResponse) {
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

  async function handleLogout() {
    const previousRole = user?.role;
    const previousRecCode = user?.recipient_code;
    try {
      await authApi.logout();
    } catch {
      // Clear local session even if offline or token already expired
    } finally {
      await offlineAuth.lockOnLogout(previousRecCode);
      clearAuthSession();
      setUser(null);
      navigate(previousRole === "RECIPIENT" ? "/login/recipient" : "/login/officer");
    }
  }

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
          />
        ) : (
          <RecipientDashboardPage user={user} onUserUpdated={handleUserUpdated} />
        );
      }
      return <SuperAdminDashboardPage user={user} />;
    }

    if (path.startsWith("/admin/documents/")) {
      const docId = decodeURIComponent(path.replace("/admin/documents/", ""));
      if (!user) return <OfficerLoginPage onSuccess={handleAuthSuccess} onNavigate={navigate} />;
      if (user.role === "SUPER_ADMIN") return <SuperAdminDashboardPage user={user} />;
      if (user.role !== "ADMIN") {
        return <RecipientDashboardPage user={user} onUserUpdated={handleUserUpdated} />;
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
        return <RecipientDashboardPage user={user} onUserUpdated={handleUserUpdated} />;
      }
      const initialSec =
        path === "/admin/industry" || path === "/admin/organization" ? "industry" : "dashboard";
      return (
        <AdminDashboardPage
          user={user}
          initialSection={initialSec}
          onUserUpdated={handleUserUpdated}
          onOpenDocument={(docId) => navigate(`/admin/documents/${encodeURIComponent(docId)}`)}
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
          />
        );
      }
      return <RecipientDashboardPage user={user} onUserUpdated={handleUserUpdated} />;
    }

    if (user) {
      if (user.role === "SUPER_ADMIN") return <SuperAdminDashboardPage user={user} />;
      return user.role === "ADMIN" ? (
        <AdminDashboardPage
          user={user}
          onUserUpdated={handleUserUpdated}
          onOpenDocument={(docId) => navigate(`/admin/documents/${encodeURIComponent(docId)}`)}
        />
      ) : (
        <RecipientDashboardPage user={user} onUserUpdated={handleUserUpdated} />
      );
    }

    if (path === "/login") {
      return (
        <LoginPortalPage
          activeRoleTab="select"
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
    return <WelcomePage onGetStarted={() => navigate("/login")} />;
  }

  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="brand-header">
          <BrandLogo size={40} />
          <div>
            <h1>ProvenanceGuard</h1>
            <p className="subtitle">Secure. Verify. Trust.</p>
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
            <button type="button" className="btn secondary" onClick={() => void handleLogout()}>
              Sign Out
            </button>
          )}
        </div>
      </header>

      <main className="app-main">{renderRoute()}</main>
    </div>
  );
}

export default App;
