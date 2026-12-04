import { useMutation, useQueryClient } from "@tanstack/react-query";

import { ApiError, apiPatch, apiPost, isNotFound } from "../api/client";
import { queryKeys, useReportHistoryQuery, useReportQuery } from "../api/queries";
import type { AnalystVerdict, CaseReportRead } from "../api/types";
import { Badge, ReportStatusBadge, VerdictBadge } from "../components/Badge";
import { EmptyState, ErrorState, LoadingBlock } from "../components/Feedback";
import { Icon } from "../components/Icon";
import { ReportView } from "../components/ReportView";
import { CodeValue } from "../components/Value";
import { formatDateTime, shortId } from "../lib/format";
import { useCaseContext } from "./CaseLayout";

export function CaseReportPage() {
  const caseDetail = useCaseContext();
  const queryClient = useQueryClient();
  const reportQuery = useReportQuery(caseDetail.id);
  const historyQuery = useReportHistoryQuery(caseDetail.id);

  const investigate = useMutation({
    mutationFn: () =>
      apiPost<CaseReportRead>(`/api/cases/${caseDetail.id}/investigate`),
    onSuccess: (report) => {
      queryClient.setQueryData(queryKeys.report(caseDetail.id), report);
      void queryClient.invalidateQueries({
        queryKey: queryKeys.reportHistory(caseDetail.id),
      });
    },
  });

  const verdict = useMutation({
    mutationFn: (payload: { analyst_verdict: AnalystVerdict; analyst_note?: string }) =>
      apiPatch<CaseReportRead>(`/api/cases/${caseDetail.id}/report`, payload),
    onSuccess: (report) => {
      queryClient.setQueryData(queryKeys.report(caseDetail.id), report);
    },
  });

  const notFound = reportQuery.isError && isNotFound(reportQuery.error);
  const investigateError =
    investigate.error instanceof ApiError || investigate.error instanceof Error
      ? investigate.error.message
      : null;

  function generate() {
    investigate.mutate();
  }

  function submitVerdict(v: AnalystVerdict) {
    verdict.mutate({ analyst_verdict: v });
  }

  const currentVerdict = reportQuery.data?.analyst_verdict ?? null;

  return (
    <div className="page-stack">
      <section className="panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">Model request</p>
            <h2>Investigation report</h2>
          </div>
          <Badge tone="ai">advisory</Badge>
        </div>
        <p className="prose">
          Sends case evidence, deterministic findings, and retrieved knowledge chunks to the local model.
          Output is schema-validated and stored. Nothing here is authoritative — it&apos;s a structured read of what the model saw.
        </p>
        <div className="report-controls">
          <button
            className="button button-primary"
            disabled={investigate.isPending}
            onClick={generate}
            type="button"
          >
            <Icon name="spark" size={16} />
            {investigate.isPending
              ? "Running…"
              : reportQuery.data
                ? "Re-run"
                : "Run report"}
          </button>
          <span className="muted">
            Takes up to the configured model timeout. Go get a coffee.
          </span>
        </div>
        {investigateError ? (
          <p className="form-error" role="alert">
            {investigateError}
          </p>
        ) : null}
      </section>

      {reportQuery.isLoading ? <LoadingBlock label="Loading report" rows={6} /> : null}

      {notFound && !investigate.isPending ? (
        <section className="panel">
          <EmptyState
            title="No report yet"
            message="Link some evidence first, then run a report. Failed and rejected attempts stay in audit history but aren't shown here."
          />
        </section>
      ) : null}

      {reportQuery.isError && !notFound ? (
        <ErrorState
          error={reportQuery.error}
          title="Report is unavailable"
          onRetry={() => void reportQuery.refetch()}
        />
      ) : null}

      {investigate.isPending ? <LoadingBlock label="Generating report" rows={8} /> : null}

      {reportQuery.data ? (
        <>
          <section className="panel report-meta">
            <div>
              <span>Generated</span>
              <strong>{formatDateTime(reportQuery.data.generated_at)}</strong>
            </div>
            <div>
              <span>Model</span>
              <strong>{reportQuery.data.model_name}</strong>
            </div>
            <div>
              <span>Prompt</span>
              <strong>{reportQuery.data.prompt_version}</strong>
            </div>
            <div>
              <span>Validation</span>
              <strong>
                <ReportStatusBadge status={reportQuery.data.validation_status} />
              </strong>
            </div>
            <div>
              <span>Analyst verdict</span>
              <strong>
                {currentVerdict ? (
                  <VerdictBadge verdict={currentVerdict} />
                ) : (
                  <span className="muted">none</span>
                )}
              </strong>
            </div>
            <div>
              <span>Packet hash</span>
              <strong>
                <CodeValue value={reportQuery.data.packet_hash} copy>
                  {shortId(reportQuery.data.packet_hash, 16)}
                </CodeValue>
              </strong>
            </div>
          </section>

          <section className="panel">
            <div className="panel-heading">
              <div>
                <p className="eyebrow">Your call</p>
                <h2>Analyst verdict</h2>
              </div>
              {currentVerdict ? <VerdictBadge verdict={currentVerdict} /> : null}
            </div>
            <p className="prose">
              Mark this report to record your assessment. This doesn&apos;t change the report — it annotates it.
            </p>
            <div className="report-controls">
              <button
                className="button button-secondary"
                disabled={verdict.isPending}
                onClick={() => submitVerdict("confirmed")}
                type="button"
                aria-pressed={currentVerdict === "confirmed"}
                style={currentVerdict === "confirmed" ? { borderColor: "var(--success)", color: "var(--success)" } : undefined}
              >
                Confirmed
              </button>
              <button
                className="button button-secondary"
                disabled={verdict.isPending}
                onClick={() => submitVerdict("inconclusive")}
                type="button"
                aria-pressed={currentVerdict === "inconclusive"}
                style={currentVerdict === "inconclusive" ? { borderColor: "var(--amber)", color: "var(--amber)" } : undefined}
              >
                Inconclusive
              </button>
              <button
                className="button button-secondary"
                disabled={verdict.isPending}
                onClick={() => submitVerdict("disputed")}
                type="button"
                aria-pressed={currentVerdict === "disputed"}
                style={currentVerdict === "disputed" ? { borderColor: "var(--danger)", color: "var(--danger)" } : undefined}
              >
                Disputed
              </button>
            </div>
            {verdict.error instanceof Error ? (
              <p className="form-error" role="alert">
                {verdict.error.message}
              </p>
            ) : null}
          </section>

          <ReportView caseDetail={caseDetail} report={reportQuery.data.report} />
        </>
      ) : null}

      {/* Attempt history */}
      <section className="panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">Audit trail</p>
            <h2>Attempt history</h2>
          </div>
          {historyQuery.data ? (
            <Badge tone="neutral">{historyQuery.data.pagination.total}</Badge>
          ) : null}
        </div>
        {historyQuery.isLoading ? <LoadingBlock label="Loading history" rows={3} /> : null}
        {historyQuery.isError ? (
          <ErrorState
            error={historyQuery.error}
            title="History unavailable"
            onRetry={() => void historyQuery.refetch()}
          />
        ) : null}
        {historyQuery.data && historyQuery.data.items.length === 0 ? (
          <p className="muted">No attempts yet.</p>
        ) : null}
        {historyQuery.data && historyQuery.data.items.length > 0 ? (
          <div className="reference-list">
            {historyQuery.data.items.map((attempt) => (
              <div className="reference-card" key={attempt.id}>
                <div className="reference-meta" style={{ flexDirection: "column", alignItems: "flex-start", gap: "4px" }}>
                  <span style={{ fontFamily: "var(--font-mono, monospace)", fontSize: "0.68rem", color: "var(--faint)" }}>
                    {formatDateTime(attempt.generated_at)} · {attempt.model_name}
                  </span>
                </div>
                <div style={{ display: "flex", gap: "6px", alignItems: "center" }}>
                  <ReportStatusBadge status={attempt.validation_status} />
                  {attempt.analyst_verdict ? (
                    <VerdictBadge verdict={attempt.analyst_verdict} />
                  ) : null}
                  {!attempt.has_report ? (
                    <Badge tone="danger">no output</Badge>
                  ) : null}
                </div>
                {attempt.failure_reason ? (
                  <p className="muted" style={{ margin: 0, fontSize: "0.78rem" }}>
                    {attempt.failure_reason}
                  </p>
                ) : null}
              </div>
            ))}
          </div>
        ) : null}
      </section>
    </div>
  );
}
