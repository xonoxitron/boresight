import { Component } from "react";
import type { ErrorInfo, ReactNode } from "react";
import { copyText } from "@/lib/export";
import s from "./ErrorBoundary.module.css";

type Props = {
  name?: string;
  compact?: boolean;
  resetKeys?: unknown[];
  onReset?: () => void;
  fallback?: ReactNode;
  children: ReactNode;
};

type State = {
  error: Error | null;
  componentStack: string;
  copied: boolean;
};

function keysChanged(prev?: unknown[], next?: unknown[]): boolean {
  if (!prev && !next) return false;
  if (!prev || !next || prev.length !== next.length) return true;
  for (let i = 0; i < prev.length; i++) {
    if (!Object.is(prev[i], next[i])) return true;
  }
  return false;
}

export default class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null, componentStack: "", copied: false };

  static getDerivedStateFromError(error: Error): Partial<State> {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    this.setState({ componentStack: info.componentStack || "" });
    if (typeof console !== "undefined" && typeof console.error === "function") {
      console.error(`[Boresight ErrorBoundary:${this.props.name || "View"}]`, error);
    }
  }

  componentDidUpdate(prevProps: Props): void {
    if (this.state.error && keysChanged(prevProps.resetKeys, this.props.resetKeys)) {
      this.setState({ error: null, componentStack: "", copied: false });
    }
  }

  handleReset = () => {
    this.setState({ error: null, componentStack: "", copied: false });
    this.props.onReset?.();
  };

  handleReload = () => {
    if (typeof window !== "undefined") {
      window.location.reload();
    }
  };

  handleCopyDiagnostics = async () => {
    const diag = {
      boundary: this.props.name || "View",
      message: this.state.error?.message || "Unknown render fault",
      name: this.state.error?.name || "Error",
      stack: this.state.error?.stack || "",
      componentStack: this.state.componentStack,
      href: typeof window !== "undefined" ? window.location.href : "",
      timestamp: new Date().toISOString(),
    };
    const ok = await copyText(JSON.stringify(diag, null, 2));
    if (ok) {
      this.setState({ copied: true });
      window.setTimeout(() => this.setState({ copied: false }), 1800);
    }
  };

  render() {
    if (!this.state.error) {
      return this.props.children;
    }
    if (this.props.fallback) {
      return this.props.fallback;
    }

    const { name = "View", compact = false } = this.props;
    const { error, copied } = this.state;

    return (
      <div
        className={`${s.wrap} ${compact ? s.compact : ""}`}
        role="alert"
        aria-live="assertive"
      >
        <div className={s.card}>
          <span className={s.eyebrow}>OFFLINE RENDER RECOVERY · {name.toUpperCase()}</span>
          <h2 className={s.title}>Component Render Fault Isolated</h2>
          <p className={s.msg}>{error.message || "An unexpected rendering error occurred."}</p>
          <div className={s.actions}>
            <button type="button" className={s.primary} onClick={this.handleReset}>
              Reset View
            </button>
            <button type="button" className={s.btn} onClick={this.handleReload}>
              Reload
            </button>
            <button type="button" className={s.btn} onClick={this.handleCopyDiagnostics}>
              {copied ? "Copied Diagnostics" : "Copy Offline Diagnostics"}
            </button>
          </div>
        </div>
      </div>
    );
  }
}
