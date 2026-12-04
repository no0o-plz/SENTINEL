import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";

import { ApiError, apiPost } from "../api/client";
import { queryKeys } from "../api/queries";
import type { CaseCorrelatePayload, CaseDetail } from "../api/types";
import { ConfidenceBadge } from "../components/Badge";
import { EmptyState, InlineNotice } from "../components/Feedback";
import { Icon } from "../components/Icon";
import { CodeValue } from "../components/Value";
import { humanize, isUuid } from "../lib/format";
import { useCaseContext } from "./CaseLayout";

export function CaseOverviewPage() {
  const caseDetail = useCaseContext();
  const queryClient = useQueryClient();
  const [anchorEventId, setAnchorEventId] = useState(
    caseDetail.evidence[0]?.event_id ?? "",
  );
  const [windowMinutes, setWindowMinutes] = useState("30");
  const [formError, setFormError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  useEffect(() => {
    if (!anchorEventId && caseDetail.evidence[0]) {
      setAnchorEventId(caseDetail.evidence[0].event_id);
    }
  }, [anchorEventId, caseDetail.evidence]);

  const correlate = useMutation({
    mutationFn: (payload: CaseCorrelatePayload) =>
      apiPost<CaseDetail>(`/api/cases/${caseDetail.id}/correlate`, payload),
    onSuccess: (updated) => {
      const evidenceAdded = updated.evidence_count - caseDetail.evidence_count;
      const findingsAdded = updated.finding_count - caseDetail.finding_count;
      queryClient.setQueryData(queryKeys.case(updated.id), updated);
      void queryClient.invalidateQueries({
        queryKey: ["case", updated.id, "timeline"],
      });
      void queryClient.invalidateQueries({ queryKey: ["cases"] });
      setMessage(
        `Correlation complete. ${Math.max(0, evidenceAdded)} evidence link(s) and ${Math.max(0, findingsAdded)} finding(s) added.`,
      );
    },
  });

  function submitCorrelation(event: FormEvent) {
    event.preventDefault();
    const anchor = anchorEventId.trim();
    if (!isUuid(anchor)) {
      setFormError("Enter a valid event UUID for the correlation anchor.");
      return;
    }
    const parsedWindow = Number(windowMinutes);
    if (!Number.isInteger(parsedWindow) || parsedWindow < 1 || parsedWindow > 1440) {
      setFormError("Window must be an integer from 1 to 1440 minutes.");
      return;
    }
    setFormError(null);
    setMessage(null);
    correlate.mutate({
      anchor_event_id: anchor,
      window_minutes: parsedWindow,
    });
  }

  const mutationError =
    correlate.error instanceof ApiError || correlate.error instanceof Error
      ? correlate.error.message
      : null;

  return (
    <div className="page-stack">
      {message ? <InlineNotice tone="success">{message}</InlineNotice> : null}

      <div className="metric-grid">
        <div className="metric-card">
          <span>Evidence</span>
          <strong>{caseDetail.evidence_count}</strong>
          <Link className="text-link" to={`/cases/${caseDetail.id}/evidence`}>
            Review evidence <Icon name="arrowRight" size={14} />
          </Link>
        </div>
        <div className="metric-card">
          <span>Findings</span>
          <strong>{caseDetail.finding_count}</strong>
          <span className="metric-note">Deterministic correlation only</span>
        </div>
        <div className="metric-card">
          <span>Case status</span>
          <strong className="metric-word">{humanize(caseDetail.status)}</strong>
          <span className="metric-note">{humanize(caseDetail.severity)} severity</span>
        </div>
      </div>

      <section className="panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">Analyst context</p>
            <h2>Summary</h2>
          </div>
        </div>
        {caseDetail.analyst_summary ? (
          <p className="prose">{caseDetail.analyst_summary}</p>
        ) : (
          <p className="muted">No analyst summary was recorded for this case.</p>
        )}
      </section>

      <div className="split-grid">
        <section className="panel">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">Deterministic</p>
              <h2>Run correlation</h2>
            </div>
          </div>
          {caseDetail.evidence.length === 0 ? (
            <p className="muted">
              Link at least one evidence event before running correlation.
            </p>
          ) : (
            <form className="stack-form" onSubmit={submitCorrelation}>
              <label>
                <span>Anchor event ID</span>
                <input
                  onChange={(event) => setAnchorEventId(event.target.value)}
                  placeholder="00000000-0000-0000-0000-000000000000"
                  value={anchorEventId}
                />
              </label>
              <label>
                <span>Window in minutes</span>
                <input
                  max={1440}
                  min={1}
                  onChange={(event) => setWindowMinutes(event.target.value)}
                  type="number"
                  value={windowMinutes}
                />
              </label>
              {formError ? <p className="form-error">{formError}</p> : null}
              {mutationError ? (
                <p className="form-error" role="alert">
                  {mutationError}
                </p>
              ) : null}
              <button
                className="button button-primary"
                disabled={correlate.isPending}
                type="submit"
              >
                {correlate.isPending ? "Correlating…" : "Run correlation"}
              </button>
              <p className="form-hint">
                Correlation uses same-process and parent/child rules. It never executes
                response actions.
              </p>
            </form>
          )}
        </section>

        <section className="panel">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">Advisory</p>
              <h2>AI investigation</h2>
            </div>
            <Icon name="spark" size={20} />
          </div>
          <p className="prose">
            Generate a bounded report from case evidence and retrieved knowledge. Model
            output is schema-validated but remains advisory.
          </p>
          <Link className="button button-secondary" to={`/cases/${caseDetail.id}/report`}>
            Open report workspace
          </Link>
        </section>
      </div>

      <section className="panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">Explainable rules</p>
            <h2>Findings</h2>
          </div>
        </div>
        {caseDetail.findings.length === 0 ? (
          <EmptyState
            title="No findings yet"
            message="Run deterministic correlation from a linked evidence event to create explainable findings."
          />
        ) : (
          <div className="finding-list">
            {caseDetail.findings.map((finding) => (
              <article className="finding-card" key={finding.id}>
                <div className="finding-heading">
                  <div>
                    <span className="eyebrow">{finding.rule_id}</span>
                    <h3>{finding.summary}</h3>
                  </div>
                  <ConfidenceBadge confidence={finding.confidence} />
                </div>
                <p className="prose">{finding.rationale}</p>
                <dl className="detail-grid">
                  <div>
                    <dt>Rule version</dt>
                    <dd>{finding.rule_version}</dd>
                  </div>
                  <div>
                    <dt>Matched events</dt>
                    <dd>{finding.matched_event_ids.length}</dd>
                  </div>
                </dl>
                {finding.matched_event_ids.length > 0 ? (
                  <div className="chip-list">
                    {finding.matched_event_ids.map((eventId) => (
                      <CodeValue key={eventId} value={eventId}>
                        {eventId.slice(0, 12)}…
                      </CodeValue>
                    ))}
                  </div>
                ) : null}
              </article>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
