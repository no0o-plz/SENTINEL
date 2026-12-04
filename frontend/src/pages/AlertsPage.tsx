import { useState, type FormEvent } from "react";

import { useAlertsQuery } from "../api/queries";
import { Badge } from "../components/Badge";
import { EmptyState, ErrorState, LoadingBlock } from "../components/Feedback";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Pagination } from "../components/Pagination";
import { RawJson } from "../components/RawJson";
import { TextValue } from "../components/Value";
import { formatDateTime, humanize } from "../lib/format";

const PAGE_SIZE = 25;

interface AlertFilters {
  agentId?: string;
  minLevel?: number;
}

function levelTone(level?: number | null) {
  if (typeof level !== "number") {
    return "neutral" as const;
  }
  if (level >= 12) {
    return "danger" as const;
  }
  if (level >= 7) {
    return "warning" as const;
  }
  return "neutral" as const;
}

export function AlertsPage() {
  const [agentInput, setAgentInput] = useState("");
  const [minLevelInput, setMinLevelInput] = useState("");
  const [filters, setFilters] = useState<AlertFilters>({});
  const [offset, setOffset] = useState(0);
  const [formError, setFormError] = useState<string | null>(null);
  const query = useAlertsQuery({
    limit: PAGE_SIZE,
    offset,
    agentId: filters.agentId,
    minLevel: filters.minLevel,
  });

  function applyFilters(event: FormEvent) {
    event.preventDefault();
    const agentId = agentInput.trim();
    if (agentId && !/^\d{3,}$/.test(agentId)) {
      setFormError("Agent ID must contain at least three digits.");
      return;
    }
    const minLevel = minLevelInput ? Number(minLevelInput) : undefined;
    if (minLevel !== undefined && (!Number.isInteger(minLevel) || minLevel < 0 || minLevel > 16)) {
      setFormError("Minimum rule level must be an integer from 0 to 16.");
      return;
    }
    setFormError(null);
    setOffset(0);
    setFilters({ agentId: agentId || undefined, minLevel });
  }

  function resetFilters() {
    setAgentInput("");
    setMinLevelInput("");
    setFormError(null);
    setOffset(0);
    setFilters({});
  }

  return (
    <div className="page-stack">
      <PageHeader
        eyebrow="Wazuh Indexer"
        title="Alerts"
        description="Read-only Wazuh alert view. Raw telemetry is displayed as untrusted text."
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

      <form className="filter-bar panel" onSubmit={applyFilters}>
        <label>
          <span>Agent ID</span>
          <input
            inputMode="numeric"
            onChange={(event) => setAgentInput(event.target.value)}
            placeholder="003"
            value={agentInput}
          />
        </label>
        <label>
          <span>Minimum rule level</span>
          <input
            inputMode="numeric"
            max={16}
            min={0}
            onChange={(event) => setMinLevelInput(event.target.value)}
            placeholder="0–16"
            type="number"
            value={minLevelInput}
          />
        </label>
        <div className="filter-actions">
          <button className="button button-primary" type="submit">
            <Icon name="search" size={16} />
            Apply filters
          </button>
          <button className="button button-secondary" onClick={resetFilters} type="button">
            Reset
          </button>
        </div>
        {formError ? <p className="form-error">{formError}</p> : null}
      </form>

      <section className="panel panel-flush">
        {query.isLoading ? <LoadingBlock label="Loading alerts" /> : null}
        {query.isError ? (
          <ErrorState
            error={query.error}
            title="Alerts are unavailable"
            onRetry={() => void query.refetch()}
          />
        ) : null}
        {query.data && query.data.items.length === 0 ? (
          <EmptyState
            title="No matching alerts"
            message="Adjust the filters or confirm that the Wazuh Indexer is configured and reachable."
          />
        ) : null}
        {query.data && query.data.items.length > 0 ? (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Rule</th>
                    <th>Agent</th>
                    <th>Level</th>
                    <th>Groups</th>
                    <th>Source</th>
                  </tr>
                </thead>
                <tbody>
                  {query.data.items.map((alert, index) => (
                    <tr key={alert.document_id ?? `${alert.rule_id ?? "alert"}-${index}`}>
                      <td className="nowrap">{formatDateTime(alert.timestamp)}</td>
                      <td>
                        <strong>{alert.rule_description ?? "Untitled rule"}</strong>
                        <small className="table-subtext">
                          {alert.rule_id ? `Rule ${alert.rule_id}` : "Unknown rule"}
                        </small>
                      </td>
                      <td>
                        <TextValue value={alert.agent_name} />
                        {alert.agent_id ? (
                          <small className="table-subtext">Agent {alert.agent_id}</small>
                        ) : null}
                      </td>
                      <td>
                        <Badge tone={levelTone(alert.rule_level)}>
                          {alert.rule_level ?? "—"}
                        </Badge>
                      </td>
                      <td>
                        {alert.rule_groups?.length ? (
                          <div className="chip-list">
                            {alert.rule_groups.slice(0, 4).map((group) => (
                              <span className="chip" key={group}>
                                {humanize(group)}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                      <td>
                        <RawJson label="Inspect" value={alert.raw_json} />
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
