import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";

import { ApiError, apiPost } from "../api/client";
import { useCasesQuery } from "../api/queries";
import type {
  CaseCreatePayload,
  CaseDetail,
  CaseSeverity,
  CaseStatus,
} from "../api/types";
import { CaseStatusBadge, SeverityBadge } from "../components/Badge";
import { EmptyState, ErrorState, LoadingBlock } from "../components/Feedback";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Pagination } from "../components/Pagination";
import { formatDateTime, humanize, shortId } from "../lib/format";

const PAGE_SIZE = 20;

export function CasesPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<CaseStatus | "">("");
  const [severity, setSeverity] = useState<CaseSeverity | "">("");
  const [offset, setOffset] = useState(0);
  const [showCreate, setShowCreate] = useState(false);
  const [title, setTitle] = useState("");
  const [newSeverity, setNewSeverity] = useState<CaseSeverity>("medium");
  const [summary, setSummary] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  const query = useCasesQuery({
    limit: PAGE_SIZE,
    offset,
    status: status || undefined,
    severity: severity || undefined,
  });

  const createCase = useMutation({
    mutationFn: (payload: CaseCreatePayload) => apiPost<CaseDetail>("/api/cases", payload),
    onSuccess: (created) => {
      void queryClient.invalidateQueries({ queryKey: ["cases"] });
      setTitle("");
      setNewSeverity("medium");
      setSummary("");
      setShowCreate(false);
      navigate(`/cases/${created.id}`);
    },
  });

  function submitCase(event: FormEvent) {
    event.preventDefault();
    const trimmedTitle = title.trim();
    if (!trimmedTitle) {
      setFormError("A case title is required.");
      return;
    }
    setFormError(null);
    createCase.mutate({
      title: trimmedTitle,
      severity: newSeverity,
      analyst_summary: summary.trim() || null,
    });
  }

  function updateStatus(value: string) {
    setStatus(value as CaseStatus | "");
    setOffset(0);
  }

  function updateSeverity(value: string) {
    setSeverity(value as CaseSeverity | "");
    setOffset(0);
  }

  const mutationError =
    createCase.error instanceof ApiError
      ? createCase.error.message
      : createCase.error instanceof Error
        ? createCase.error.message
        : null;

  return (
    <div className="page-stack">
      <PageHeader
        eyebrow="Investigation"
        title="Cases"
        description="Group evidence, preserve analyst context, and drive deterministic correlation."
        actions={
          <button
            className="button button-primary"
            onClick={() => setShowCreate((current) => !current)}
            type="button"
          >
            <Icon name={showCreate ? "chevronLeft" : "plus"} size={16} />
            {showCreate ? "Close form" : "New case"}
          </button>
        }
      />

      {showCreate ? (
        <form className="panel case-create-form" onSubmit={submitCase}>
          <div className="panel-heading">
            <div>
              <p className="eyebrow">Local write</p>
              <h2>Create a case</h2>
            </div>
          </div>
          <label>
            <span>Title</span>
            <input
              maxLength={255}
              onChange={(event) => setTitle(event.target.value)}
              placeholder="Suspicious PowerShell launch on finance workstation"
              required
              value={title}
            />
          </label>
          <label>
            <span>Severity</span>
            <select
              onChange={(event) => setNewSeverity(event.target.value as CaseSeverity)}
              value={newSeverity}
            >
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
          </label>
          <label className="form-span">
            <span>Analyst summary</span>
            <textarea
              maxLength={10000}
              onChange={(event) => setSummary(event.target.value)}
              placeholder="What the analyst has observed so far. This is analyst context, not model output."
              rows={4}
              value={summary}
            />
          </label>
          {formError ? <p className="form-error form-span">{formError}</p> : null}
          {mutationError ? (
            <p className="form-error form-span" role="alert">
              {mutationError}
            </p>
          ) : null}
          <div className="form-actions form-span">
            <button
              className="button button-primary"
              disabled={createCase.isPending}
              type="submit"
            >
              {createCase.isPending ? "Creating…" : "Create case"}
            </button>
            <button
              className="button button-secondary"
              onClick={() => setShowCreate(false)}
              type="button"
            >
              Cancel
            </button>
          </div>
        </form>
      ) : null}

      <div className="filter-bar panel">
        <label>
          <span>Status</span>
          <select onChange={(event) => updateStatus(event.target.value)} value={status}>
            <option value="">Any status</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="closed">Closed</option>
          </select>
        </label>
        <label>
          <span>Severity</span>
          <select onChange={(event) => updateSeverity(event.target.value)} value={severity}>
            <option value="">Any severity</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
        </label>
      </div>

      <section className="panel panel-flush">
        {query.isLoading ? <LoadingBlock label="Loading cases" /> : null}
        {query.isError ? (
          <ErrorState
            error={query.error}
            title="Cases are unavailable"
            onRetry={() => void query.refetch()}
          />
        ) : null}
        {query.data && query.data.items.length === 0 ? (
          <EmptyState
            title="No cases match"
            message="Adjust the filters or create a case to start an investigation."
            action={
              <button
                className="button button-primary"
                onClick={() => setShowCreate(true)}
                type="button"
              >
                Create a case
              </button>
            }
          />
        ) : null}
        {query.data && query.data.items.length > 0 ? (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Case</th>
                    <th>Status</th>
                    <th>Severity</th>
                    <th>Created</th>
                    <th>Updated</th>
                  </tr>
                </thead>
                <tbody>
                  {query.data.items.map((item) => (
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
                      <td>{formatDateTime(item.created_at)}</td>
                      <td>
                        {formatDateTime(item.updated_at)}
                        <small className="table-subtext">
                          {humanize(item.status)} case
                        </small>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination pagination={query.data.pagination} onOffsetChange={setOffset} />
          </>
        ) : null}
      </section>
    </div>
  );
}
