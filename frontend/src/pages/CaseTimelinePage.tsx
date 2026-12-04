import { useState } from "react";

import { useCaseTimelineQuery } from "../api/queries";
import { EmptyState, ErrorState, LoadingBlock } from "../components/Feedback";
import { Pagination } from "../components/Pagination";
import { CodeValue, TextValue } from "../components/Value";
import { formatDateTime, humanize } from "../lib/format";
import { useCaseContext } from "./CaseLayout";

const PAGE_SIZE = 50;

export function CaseTimelinePage() {
  const caseDetail = useCaseContext();
  const [offset, setOffset] = useState(0);
  const query = useCaseTimelineQuery(caseDetail.id, {
    limit: PAGE_SIZE,
    offset,
  });

  return (
    <div className="page-stack">
      <section className="panel panel-flush">
        <div className="panel-heading panel-heading-padded">
          <div>
            <p className="eyebrow">Linked evidence only</p>
            <h2>Case timeline</h2>
          </div>
          <span className="muted">Ordered by source event time</span>
        </div>
        {query.isLoading ? <LoadingBlock label="Loading timeline" /> : null}
        {query.isError ? (
          <ErrorState
            error={query.error}
            title="Timeline is unavailable"
            onRetry={() => void query.refetch()}
          />
        ) : null}
        {query.data && query.data.items.length === 0 ? (
          <EmptyState
            title="No linked events"
            message="Link evidence to this case to build the investigation timeline."
          />
        ) : null}
        {query.data && query.data.items.length > 0 ? (
          <>
            <ol className="timeline">
              {query.data.items.map((item) => (
                <li className="timeline-item" key={item.event_id}>
                  <div className="timeline-marker" aria-hidden="true" />
                  <div className="timeline-content">
                    <div className="timeline-heading">
                      <div>
                        <span className="eyebrow">{humanize(item.relationship)}</span>
                        <h3>
                          {item.event_kind}
                          {item.event_code ? ` · ${item.event_code}` : ""}
                        </h3>
                      </div>
                      <time dateTime={item.event_time}>{formatDateTime(item.event_time)}</time>
                    </div>
                    <p className="prose">{item.rationale}</p>
                    <dl className="detail-grid">
                      <div>
                        <dt>User</dt>
                        <dd>
                          <TextValue value={item.username} />
                        </dd>
                      </div>
                      <div>
                        <dt>Process</dt>
                        <dd>
                          <TextValue value={item.process_name} />
                        </dd>
                      </div>
                      <div>
                        <dt>Source</dt>
                        <dd>
                          {item.source_system} / {item.source_index}
                        </dd>
                      </div>
                      <div>
                        <dt>Source event</dt>
                        <dd>
                          <CodeValue value={item.source_event_id}>
                            {item.source_event_id}
                          </CodeValue>
                        </dd>
                      </div>
                    </dl>
                    {item.command_line ? (
                      <pre className="command-line">{item.command_line}</pre>
                    ) : null}
                    <div className="timeline-footer">
                      <CodeValue value={item.event_id} copy>
                        Event {item.event_id.slice(0, 12)}…
                      </CodeValue>
                      <span className="muted">
                        Linked {formatDateTime(item.linked_at)}
                      </span>
                    </div>
                  </div>
                </li>
              ))}
            </ol>
            <Pagination pagination={query.data.pagination} onOffsetChange={setOffset} />
          </>
        ) : null}
      </section>
    </div>
  );
}
