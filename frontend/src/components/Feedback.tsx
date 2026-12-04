import type { ReactNode } from "react";

import { ApiError } from "../api/client";
import { errorMessage } from "../lib/format";
import { Icon } from "./Icon";

export function LoadingBlock({
  label = "Loading",
  rows = 5,
}: {
  label?: string;
  rows?: number;
}) {
  return (
    <div className="loading-block" role="status" aria-live="polite">
      <span className="sr-only">{label}</span>
      {Array.from({ length: rows }, (_, index) => (
        <div className="skeleton-row" key={index} />
      ))}
    </div>
  );
}

export function ErrorState({
  error,
  title = "Unable to load this view",
  onRetry,
}: {
  error: unknown;
  title?: string;
  onRetry?: () => void;
}) {
  const status = error instanceof ApiError ? `HTTP ${error.status}` : null;
  return (
    <div className="feedback feedback-error" role="alert">
      <div className="feedback-icon">
        <Icon name="alert" size={22} />
      </div>
      <div className="feedback-copy">
        <h2>{title}</h2>
        <p>{errorMessage(error)}</p>
        {status ? <p className="feedback-meta">{status}</p> : null}
      </div>
      {onRetry ? (
        <button className="button button-secondary" onClick={onRetry} type="button">
          Retry
        </button>
      ) : null}
    </div>
  );
}

export function EmptyState({
  title,
  message,
  action,
}: {
  title: string;
  message: string;
  action?: ReactNode;
}) {
  return (
    <div className="feedback feedback-empty">
      <div className="feedback-copy">
        <h2>{title}</h2>
        <p>{message}</p>
      </div>
      {action}
    </div>
  );
}

export function InlineNotice({
  children,
  tone = "info",
}: {
  children: ReactNode;
  tone?: "info" | "warning" | "success";
}) {
  return <div className={`inline-notice inline-notice-${tone}`}>{children}</div>;
}
