import { Link, NavLink, Outlet, useOutletContext, useParams } from "react-router-dom";

import { useCaseQuery } from "../api/queries";
import type { CaseDetail } from "../api/types";
import { CaseStatusBadge, SeverityBadge } from "../components/Badge";
import { CopyButton } from "../components/CopyButton";
import { ErrorState, LoadingBlock } from "../components/Feedback";
import { Icon } from "../components/Icon";
import { formatDateTime } from "../lib/format";

interface CaseContext {
  caseDetail: CaseDetail;
}

export function useCaseContext(): CaseDetail {
  return useOutletContext<CaseContext>().caseDetail;
}

export function CaseLayout() {
  const { caseId } = useParams();
  const query = useCaseQuery(caseId);

  if (query.isLoading) {
    return (
      <div className="page-stack">
        <div className="panel">
          <LoadingBlock label="Loading case" rows={6} />
        </div>
      </div>
    );
  }

  if (query.isError || !query.data) {
    return (
      <div className="page-stack">
        <ErrorState
          error={query.error}
          title="Case is unavailable"
          onRetry={() => void query.refetch()}
        />
        <Link className="text-link" to="/cases">
          <Icon name="chevronLeft" size={15} /> Back to cases
        </Link>
      </div>
    );
  }

  const caseDetail = query.data;

  return (
    <div className="page-stack">
      <div className="case-header">
        <div>
          <Link className="back-link" to="/cases">
            <Icon name="chevronLeft" size={15} /> All cases
          </Link>
          <div className="case-title-row">
            <h1>{caseDetail.title}</h1>
            <CaseStatusBadge status={caseDetail.status} />
            <SeverityBadge severity={caseDetail.severity} />
          </div>
          <div className="case-meta">
            <span>Created {formatDateTime(caseDetail.created_at)}</span>
            <span>Updated {formatDateTime(caseDetail.updated_at)}</span>
            <span className="inline-code">
              {caseDetail.id}
              <CopyButton value={caseDetail.id} label="Copy ID" />
            </span>
          </div>
        </div>
        <Link className="button button-secondary" to={`/cases/${caseDetail.id}/report`}>
          <Icon name="spark" size={16} />
          Report
        </Link>
      </div>

      <nav className="tabs" aria-label="Case sections">
        <NavLink
          className={({ isActive }) => (isActive ? "tab active" : "tab")}
          end
          to={`/cases/${caseDetail.id}`}
        >
          Overview
        </NavLink>
        <NavLink
          className={({ isActive }) => (isActive ? "tab active" : "tab")}
          to={`/cases/${caseDetail.id}/timeline`}
        >
          Timeline
        </NavLink>
        <NavLink
          className={({ isActive }) => (isActive ? "tab active" : "tab")}
          to={`/cases/${caseDetail.id}/evidence`}
        >
          Evidence
        </NavLink>
        <NavLink
          className={({ isActive }) => (isActive ? "tab active" : "tab")}
          to={`/cases/${caseDetail.id}/report`}
        >
          Report
        </NavLink>
      </nav>

      <Outlet context={{ caseDetail } satisfies CaseContext} />
    </div>
  );
}
