import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";

import { useCasesQuery } from "../api/queries";
import { CaseStatusBadge, SeverityBadge } from "../components/Badge";
import { EmptyState, ErrorState, LoadingBlock } from "../components/Feedback";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { formatDateTime, isUuid, shortId } from "../lib/format";

export function ReportsPage() {
  const navigate = useNavigate();
  const cases = useCasesQuery({ limit: 20, offset: 0 });
  const [caseId, setCaseId] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  function openReport(event: FormEvent) {
    event.preventDefault();
    const trimmed = caseId.trim();
    if (!isUuid(trimmed)) {
      setFormError("Enter a valid case UUID.");
      return;
    }
    setFormError(null);
    navigate(`/cases/${trimmed}/report`);
  }

  return (
    <div className="page-stack">
      <PageHeader
        eyebrow="Advisory output"
        title="Reports"
        description="Open the latest validated investigation report for a case. Failed and rejected attempts remain in audit history but are not shown here."
      />

      <section className="panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">Direct access</p>
            <h2>Open by case ID</h2>
          </div>
        </div>
        <form className="inline-form inline-form-wide" onSubmit={openReport}>
          <label className="filter-grow">
            <span className="sr-only">Case UUID</span>
            <input
              onChange={(event) => setCaseId(event.target.value)}
              placeholder="00000000-0000-0000-0000-000000000000"
              value={caseId}
            />
          </label>
          <button className="button button-primary" type="submit">
            <Icon name="arrowRight" size={16} />
            Open report
          </button>
        </form>
        {formError ? <p className="form-error">{formError}</p> : null}
      </section>

      <section className="panel panel-flush">
        <div className="panel-heading panel-heading-padded">
          <div>
            <p className="eyebrow">Recent cases</p>
            <h2>Report workspace</h2>
          </div>
          <Link className="text-link" to="/cases">
            All cases <Icon name="arrowRight" size={15} />
          </Link>
        </div>
        {cases.isLoading ? <LoadingBlock label="Loading cases" /> : null}
        {cases.isError ? (
          <ErrorState
            error={cases.error}
            title="Cases are unavailable"
            onRetry={() => void cases.refetch()}
          />
        ) : null}
        {cases.data && cases.data.items.length === 0 ? (
          <EmptyState
            title="No cases available"
            message="Create a case and link evidence before generating a report."
          />
        ) : null}
        {cases.data && cases.data.items.length > 0 ? (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Case</th>
                  <th>Status</th>
                  <th>Severity</th>
                  <th>Updated</th>
                  <th>Report</th>
                </tr>
              </thead>
              <tbody>
                {cases.data.items.map((item) => (
                  <tr key={item.id}>
                    <td>
                      <Link className="case-title-link" to={`/cases/${item.id}`}>
                        {item.title}
                      </Link>
                      <small className="table-subtext">{shortId(item.id, 12)}</small>
                    </td>
                    <td>
                      <CaseStatusBadge status={item.status} />
                    </td>
                    <td>
                      <SeverityBadge severity={item.severity} />
                    </td>
                    <td>{formatDateTime(item.updated_at)}</td>
                    <td>
                      <Link className="text-link" to={`/cases/${item.id}/report`}>
                        Open report <Icon name="arrowRight" size={14} />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>
    </div>
  );
}
