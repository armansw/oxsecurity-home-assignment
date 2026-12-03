import { Component, type ErrorInfo, type ReactNode } from 'react';

interface State {
  readonly failed: boolean;
}

/**
 * Last line of defence for the UI: a render crash shows a short notice with a reload button instead of a blank page,
 * and is reported through the page's error probe (React does not pass caught render errors to window 'error').
 */
export class ErrorBoundary extends Component<{ readonly children: ReactNode }, State> {
  override state: State = { failed: false };

  static getDerivedStateFromError(): State {
    return { failed: true };
  }

  override componentDidCatch(error: Error, info: ErrorInfo): void {
    window.__cgReport?.('render', `${error.name}: ${error.message}\n${error.stack ?? ''}${info.componentStack ?? ''}`);
  }

  override render(): ReactNode {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="app-crash" role="alert">
        <h1>Something went wrong</h1>
        <p>The page hit an unexpected error. It has been reported. Your scans are not affected.</p>
        <button type="button" onClick={() => { window.location.reload(); }}>
          Reload
        </button>
      </div>
    );
  }
}
