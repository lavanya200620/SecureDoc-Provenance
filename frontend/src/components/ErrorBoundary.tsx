import { Component, type ErrorInfo, type ReactNode } from "react";

interface Props {
  children: ReactNode;
  onReset?: () => void;
}

interface State {
  hasError: boolean;
  errorMessage: string;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = {
    hasError: false,
    errorMessage: "",
  };

  static getDerivedStateFromError(error: Error): State {
    return {
      hasError: true,
      errorMessage: error?.message || "An unexpected rendering error occurred.",
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("ProvenanceGuard UI ErrorBoundary caught:", error, info);
  }

  private handleRecover = () => {
    this.setState({ hasError: false, errorMessage: "" });
    this.props.onReset?.();
  };

  render(): ReactNode {
    if (this.state.hasError) {
      return (
        <section className="auth-card stack">
          <div className="auth-badge">Application Recovery</div>
          <h2>Unable to Render Screen</h2>
          <p className="muted">
            ProvenanceGuard intercepted an unexpected error to prevent a blank screen. Your local
            cryptographic keys and offline data remain intact.
          </p>
          <div className="alert error">{this.state.errorMessage}</div>
          <div className="inline-actions">
            <button type="button" className="btn primary" onClick={this.handleRecover}>
              Return to Welcome Screen
            </button>
          </div>
        </section>
      );
    }
    return this.props.children;
  }
}
