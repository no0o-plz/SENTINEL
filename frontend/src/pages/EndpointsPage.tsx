import { useState } from "react";

import { useEndpointsQuery } from "../api/queries";
import { EmptyState, ErrorState, LoadingBlock } from "../components/Feedback";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Pagination } from "../components/Pagination";
import { RawJson } from "../components/RawJson";
import { CodeValue, TextValue } from "../components/Value";
import { formatDateTime, shortId } from "../lib/format";

const PAGE_SIZE = 25;

export function EndpointsPage() {
  const [offset, setOffset] = useState(0);
  const query = useEndpointsQuery({ limit: PAGE_SIZE, offset });

  return (
    <div className="page-stack">
      <PageHeader
        eyebrow="Inventory"
        title="Endpoints"
        description="Persisted Wazuh endpoints with normalized identity and last-seen metadata."
        actions={
          <button
            className="button button-secondary"
            onClick={() => void query.refetch()}
            type="button"
          >
            <Icon name="refresh" size={16} />
            Refresh
          </button>
        }
      />

      <section className="panel panel-flush">
        {query.isLoading ? <LoadingBlock label="Loading endpoints" /> : null}
        {query.isError ? (
          <ErrorState
            error={query.error}
            title="Endpoints are unavailable"
            onRetry={() => void query.refetch()}
          />
        ) : null}
        {query.data && query.data.items.length === 0 ? (
          <EmptyState
            title="No persisted endpoints"
            message="Run Sysmon or alert ingestion to populate the local endpoint inventory."
          />
        ) : null}
        {query.data && query.data.items.length > 0 ? (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Agent</th>
                    <th>Hostname</th>
                    <th>Platform</th>
                    <th>Last seen</th>
                    <th>Updated</th>
                    <th>Metadata</th>
                  </tr>
                </thead>
                <tbody>
                  {query.data.items.map((endpoint) => (
                    <tr key={endpoint.id}>
                      <td>
                        <CodeValue value={endpoint.wazuh_agent_id} copy>
                          {endpoint.wazuh_agent_id}
                        </CodeValue>
                        <small className="table-subtext">{shortId(endpoint.id)}</small>
                      </td>
                      <td>
                        <TextValue value={endpoint.hostname} />
                      </td>
                      <td>
                        <TextValue value={endpoint.platform} />
                      </td>
                      <td>{formatDateTime(endpoint.last_seen_at)}</td>
                      <td>{formatDateTime(endpoint.updated_at)}</td>
                      <td>
                        <RawJson label="View" value={endpoint.metadata_json} />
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
