import { Component, type ReactNode } from "react";

interface Props {
  children: ReactNode;
  fallback?: ReactNode;
}

interface State {
  hasError: boolean;
  message: string;
}

export class GraphErrorBoundary extends Component<Props, State> {
  state: State = { hasError: false, message: "" };

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, message: error.message || "Graph rendering failed" };
  }

  componentDidCatch(): void {
    // Error captured and rendered safely in fallback UI; table view remains available.
  }

  render() {
    if (this.state.hasError) {
      return (
        this.props.fallback ?? (
          <div className="card" role="alert">
            <p className="badge badge-error">Interactive graph unavailable: {this.state.message}</p>
            <p className="muted" style={{ marginTop: "0.4rem" }}>
              Switch to the Accessible Table View above to continue investigating nodes and edges.
            </p>
          </div>
        )
      );
    }
    return this.props.children;
  }
}
