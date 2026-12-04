import { Component, type ErrorInfo, type ReactNode } from "react";

export class ErrorBoundary extends Component<
  { children: ReactNode },
  { hasError: boolean }
> {
  state = { hasError: false };

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {
    // Rendering errors are surfaced without echoing telemetry into the page.
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="fatal-error">
          <h1>The interface encountered an unexpected error</h1>
          <p>Reload the page to return to the investigation workspace.</p>
          <button
            className="button button-primary"
            onClick={() => window.location.reload()}
            type="button"
          >
            Reload
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
