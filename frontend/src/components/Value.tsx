import type { ReactNode } from "react";

import { displayText, safeExternalUrl } from "../lib/format";
import { CopyButton } from "./CopyButton";
import { Icon } from "./Icon";

export function CodeValue({
  value,
  copy = false,
  children,
}: {
  value: string;
  copy?: boolean;
  children?: ReactNode;
}) {
  return (
    <span className="code-value">
      <code>{children ?? value}</code>
      {copy ? <CopyButton value={value} /> : null}
    </span>
  );
}

export function TextValue({
  value,
  empty = "—",
}: {
  value?: string | null;
  empty?: string;
}) {
  const text = displayText(value);
  return <span className={text === "—" ? "muted" : undefined}>{text || empty}</span>;
}

export function ExternalLink({
  href,
  children,
}: {
  href?: string | null;
  children?: ReactNode;
}) {
  const safeHref = safeExternalUrl(href);
  if (!safeHref) {
    return <TextValue value={href} />;
  }
  return (
    <a className="external-link" href={safeHref} rel="noreferrer noopener" target="_blank">
      {children ?? safeHref}
      <Icon name="external" size={14} />
    </a>
  );
}
