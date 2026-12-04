import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";

import { ApiError, apiPost } from "../api/client";
import { queryKeys } from "../api/queries";
import type { CaseDetail, CaseEvidenceCreatePayload } from "../api/types";
import { EmptyState, InlineNotice } from "../components/Feedback";
import { Icon } from "../components/Icon";
import { CodeValue, TextValue } from "../components/Value";
import { formatDateTime, isUuid } from "../lib/format";
import { useCaseContext } from "./CaseLayout";

export function CaseEvidencePage() {
  const caseDetail = useCaseContext();
  const queryClient = useQueryClient();
  const [eventId, setEventId] = useState("");
  const [relationship, setRelationship] = useState("related");
  const [rationale, setRationale] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const addEvidence = useMutation({
    mutationFn: (payload: CaseEvidenceCreatePayload) =>
      apiPost<CaseDetail>(`/api/cases/${caseDetail.id}/evidence`, payload),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.case(updated.id), updated);
      void queryClient.invalidateQueries({
        queryKey: ["case", updated.id, "timeline"],
      });
      setEventId("");
      setRelationship("related");
      setRationale("");
      setMessage("Evidence linked to the case.");
    },
  });

  function submitEvidence(event: FormEvent) {
    event.preventDefault();
    const parsedEventId = eventId.trim();
    if (!isUuid(parsedEventId)) {
      setFormError("Enter a valid event UUID.");
      return;
    }
    if (!relationship.trim()) {
      setFormError("A relationship label is required.");
      return;
    }
    if (!rationale.trim()) {
      setFormError("A rationale is required.");
      return;
    }
    setFormError(null);
    setMessage(null);
    addEvidence.mutate({
      event_id: parsedEventId,
      relationship: relationship.trim(),
      rationale: rationale.trim(),
    });
  }

  const mutationError =
    addEvidence.error instanceof ApiError || addEvidence.error instanceof Error
      ? addEvidence.error.message
      : null;

  return (
    <div className="page-stack">
      {message ? <InlineNotice tone="success">{message}</InlineNotice> : null}

      <div className="split-grid split-grid-wide">
        <section className="panel panel-flush">
          <div className="panel-heading panel-heading-padded">
            <div>
              <p className="eyebrow">Traceable source records</p>
              <h2>Linked evidence</h2>
            </div>
            <span className="muted">{caseDetail.evidence_count} link(s)</span>
          </div>
          {caseDetail.evidence.length === 0 ? (
            <EmptyState
              title="No evidence links"
              message="Link an event by UUID, or correlate from an anchor event once evidence exists."
            />
          ) : (
            <div className="evidence-list">
              {caseDetail.evidence.map((item) => (
                <article className="evidence-card" key={item.id}>
                  <div className="evidence-heading">
                    <div>
                      <span className="eyebrow">{item.relationship}</span>
                      <h3>
                        {item.event.event_kind}
                        {item.event.event_code ? ` · ${item.event.event_code}` : ""}
                      </h3>
                    </div>
                    <time dateTime={item.event.event_time}>
                      {formatDateTime(item.event.event_time)}
                    </time>
                  </div>
                  <p className="prose">{item.rationale}</p>
                  <dl className="detail-grid">
                    <div>
                      <dt>User</dt>
                      <dd>
                        <TextValue value={item.event.username} />
                      </dd>
                    </div>
                    <div>
                      <dt>Process</dt>
                      <dd>
                        <TextValue value={item.event.process_name} />
                      </dd>
                    </div>
                    <div>
                      <dt>Source</dt>
                      <dd>
                        {item.event.source_system} / {item.event.source_index}
                      </dd>
                    </div>
                    <div>
                      <dt>Event ID</dt>
                      <dd>
                        <CodeValue value={item.event_id} copy>
                          {item.event_id.slice(0, 12)}…
                        </CodeValue>
                      </dd>
                    </div>
                  </dl>
                  {item.event.command_line ? (
                    <pre className="command-line">{item.event.command_line}</pre>
                  ) : null}
                  <div className="timeline-footer">
                    <span className="muted">Linked {formatDateTime(item.linked_at)}</span>
                    <Link
                      className="text-link"
                      to={`/cases/${caseDetail.id}/timeline`}
                    >
                      View timeline <Icon name="arrowRight" size={14} />
                    </Link>
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>

        <section className="panel">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">Local write</p>
              <h2>Link evidence</h2>
            </div>
          </div>
          <form className="stack-form" onSubmit={submitEvidence}>
            <label>
              <span>Event UUID</span>
              <input
                onChange={(event) => setEventId(event.target.value)}
                placeholder="00000000-0000-0000-0000-000000000000"
                value={eventId}
              />
            </label>
            <label>
              <span>Relationship</span>
              <input
                maxLength={64}
                onChange={(event) => setRelationship(event.target.value)}
                placeholder="related, anchor, child, parent"
                value={relationship}
              />
            </label>
            <label>
              <span>Rationale</span>
              <textarea
                maxLength={2000}
                onChange={(event) => setRationale(event.target.value)}
                placeholder="Why this event belongs in the case."
                rows={4}
                value={rationale}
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
              disabled={addEvidence.isPending}
              type="submit"
            >
              {addEvidence.isPending ? "Linking…" : "Link evidence"}
            </button>
            <p className="form-hint">
              Evidence linking is local. Duplicate links are rejected by the backend.
            </p>
          </form>
        </section>
      </div>
    </div>
  );
}
