import { Link } from "react-router-dom";

import type { CaseDetail, InvestigationReport } from "../api/types";
import { Badge } from "./Badge";
import { CodeValue } from "./Value";

function ReportSection({
  title,
  eyebrow,
  items,
  emptyText,
  tone = "plain",
}: {
  title: string;
  eyebrow: string;
  items: string[];
  emptyText: string;
  tone?: "plain" | "advisory";
}) {
  return (
    <section className={tone === "advisory" ? "report-section advisory" : "report-section"}>
      <div className="panel-heading">
        <div>
          <p className="eyebrow">{eyebrow}</p>
          <h3>{title}</h3>
        </div>
        {tone === "advisory" ? <Badge tone="ai">Advisory</Badge> : null}
      </div>
      {items.length === 0 ? (
        <p className="muted">{emptyText}</p>
      ) : (
        <ul className="report-list">
          {items.map((item, index) => (
            <li key={`${title}-${index}`}>{item}</li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function ReportView({
  report,
  caseDetail,
}: {
  report: InvestigationReport;
  caseDetail?: CaseDetail;
}) {
  const evidenceById = new Map(
    caseDetail?.evidence.map((item) => [item.event_id, item]) ?? [],
  );

  return (
    <div className="report-view">
      <div className="ai-boundary">
        <Badge tone="ai">model output</Badge>
        <p>
          Cross-check everything. The model doesn&apos;t know what it doesn&apos;t know.
          Linked evidence and raw telemetry are the ground truth — this isn&apos;t.
        </p>
      </div>

      <section className="report-summary">
        <p className="eyebrow">Summary</p>
        <p>{report.summary}</p>
      </section>

      <div className="report-grid">
        <ReportSection
          eyebrow="Observed"
          title="Facts from evidence"
          items={report.observed_facts}
          emptyText="Nothing observed."
        />
        <ReportSection
          eyebrow="Interpretation"
          title="What the model thinks happened"
          items={report.interpretations}
          emptyText="No interpretation generated."
          tone="advisory"
        />
        <ReportSection
          eyebrow="Unverified"
          title="Hypotheses"
          items={report.hypotheses}
          emptyText="No hypotheses generated."
          tone="advisory"
        />
        <ReportSection
          eyebrow="Technique mapping"
          title="Possible TTPs"
          items={report.possible_techniques}
          emptyText="No techniques mapped."
          tone="advisory"
        />
        <ReportSection
          eyebrow="Your call"
          title="Suggested next steps"
          items={report.recommendations}
          emptyText="No recommendations generated."
          tone="advisory"
        />
        <ReportSection
          eyebrow="Gaps"
          title="What the model couldn't determine"
          items={report.unknowns}
          emptyText="No unknowns flagged."
        />
      </div>

      <section className="report-section">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">Cited evidence</p>
            <h3>Evidence references</h3>
          </div>
          <Badge tone="info">{report.evidence_references.length}</Badge>
        </div>
        {report.evidence_references.length === 0 ? (
          <p className="muted">Model cited no evidence UUIDs.</p>
        ) : (
          <div className="reference-list">
            {report.evidence_references.map((reference) => {
              const evidence = evidenceById.get(reference);
              return (
                <div className="reference-card" key={reference}>
                  <CodeValue value={reference} copy>
                    {reference}
                  </CodeValue>
                  {evidence && caseDetail ? (
                    <div className="reference-meta">
                      <span>
                        {evidence.event.event_kind}
                        {evidence.event.event_code ? ` · ${evidence.event.event_code}` : ""}
                      </span>
                      <Link className="text-link" to={`/cases/${caseDetail.id}/evidence`}>
                        Open evidence
                      </Link>
                    </div>
                  ) : (
                    <span className="muted">Reference not present in the current case view.</span>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      <section className="report-section">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">RAG context</p>
            <h3>Knowledge references</h3>
          </div>
          <Badge tone="info">{report.knowledge_references.length}</Badge>
        </div>
        {report.knowledge_references.length === 0 ? (
          <p className="muted">No knowledge chunks were retrieved or cited.</p>
        ) : (
          <div className="chip-list">
            {report.knowledge_references.map((reference) => (
              <CodeValue key={reference} value={reference}>
                {reference}
              </CodeValue>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
