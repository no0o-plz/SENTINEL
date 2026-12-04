import { Link } from "react-router-dom";

import {
  useCasesQuery,
  useEndpointsQuery,
  useHealthQuery,
  useKnowledgeDocumentsQuery,
} from "../api/queries";
import {
  Badge,
  CaseStatusBadge,
  SeverityBadge,
} from "../components/Badge";
import { EmptyState, ErrorState, LoadingBlock } from "../components/Feedback";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { formatDateTime, formatNumber, humanize, shortId } from "../lib/format";

export function OverviewPage() {
  const health = useHealthQuery();
  const cases = useCasesQuery({ limit: 5, offset: 0 });
  const endpoints = useEndpointsQuery({ limit: 1, offset: 0 });
  const knowledge = useKnowledgeDocumentsQuery({ limit: 1, offset: 0 });

  const stats = [
    {
      label: "Persisted endpoints",
      value: endpoints.data?.pagination.total,
      error: endpoints.isError,
      href: "/endpoints",
    },
    {
      label: "Cases",
      value: cases.data?.pagination.total,
      error: cases.isError,
      href: "/cases",
    },
    {
      label: "Knowledge documents",
      value: knowledge.data?.pagination.total,
      error: knowledge.isError,
      href: "/knowledge",
    },
  ];

  return (
    <div className="page-stack">
      <PageHeader
        eyebrow="Workspace"
        title="Investigation overview"
        description="Telemetry from Wazuh, structured into cases. Run correlation, pull knowledge context, ask the model — then decide."
        actions={
          <Link className="button button-primary" to="/cases">
            <Icon name="plus" size={17} />
            New case
          </Link>
        }
      />

      <section className="stat-grid" aria-label="Workspace summary">
        {stats.map((stat) => (
          <Link className="stat-card" key={stat.label} to={stat.href}>
            <span>{stat.label}</span>
            <strong>
              {stat.error
                ? "Unavailable"
                : typeof stat.value === "number"
                  ? formatNumber(stat.value)
                  : "…"}
            </strong>
            <small>
              Open view <Icon name="arrowRight" size={14} />
            </small>
          </Link>
        ))}
      </section>

      <div className="split-grid">
        <section className="panel">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">Runtime</p>
              <h2>Application health</h2>
            </div>
            {health.data ? (
              <Badge tone="success">{humanize(health.data.environment)}</Badge>
            ) : null}
          </div>
          {health.isLoading ? <LoadingBlock label="Loading health" rows={3} /> : null}
          {health.isError ? (
            <ErrorState
              error={health.error}
              title="Health check failed"
              onRetry={() => void health.refetch()}
            />
          ) : null}
          {health.data ? (
            <div className="health-panel">
              <div className="health-summary">
                <span className="health-mark">
                  <Icon name="shield" size={22} />
                </span>
                <div>
                  <strong>{health.data.app}</strong>
                  <small>
                    v{health.data.version} · {humanize(health.data.environment)}
                  </small>
                </div>
              </div>
              <dl className="config-list">
                <div>
                  <dt>Wazuh API</dt>
                  <dd>
                    <Badge tone={health.data.wazuh_api_configured ? "success" : "warning"}>
                      {health.data.wazuh_api_configured ? "Configured" : "Missing"}
                    </Badge>
                  </dd>
                </div>
                <div>
                  <dt>Wazuh Indexer</dt>
                  <dd>
                    <Badge
                      tone={health.data.wazuh_indexer_configured ? "success" : "warning"}
                    >
                      {health.data.wazuh_indexer_configured ? "Configured" : "Missing"}
                    </Badge>
                  </dd>
                </div>
                <div>
                  <dt>PostgreSQL</dt>
                  <dd>
                    <Badge tone={health.data.database_configured ? "success" : "warning"}>
                      {health.data.database_configured ? "Configured" : "Missing"}
                    </Badge>
                  </dd>
                </div>
              </dl>
            </div>
          ) : null}
        </section>

        <section className="panel">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">Guardrails</p>
              <h2>What this tool won&apos;t do</h2>
            </div>
            <Badge tone="ai">model-assisted</Badge>
          </div>
          <div className="safety-list">
            <p>No write access to Wazuh. Can&apos;t block, isolate, or touch anything.</p>
            <p>Telemetry and docs are untrusted input — never executed, never trusted as instructions.</p>
            <p>The model suggests. You confirm. Nothing acts without your explicit say-so.</p>
          </div>
          <Link className="text-link" to="/reports">
            Browse investigation reports <Icon name="arrowRight" size={15} />
          </Link>
        </section>
      </div>

      <section className="panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">Recent work</p>
            <h2>Open cases</h2>
          </div>
          <Link className="text-link" to="/cases">
            All cases <Icon name="arrowRight" size={15} />
          </Link>
        </div>
        {cases.isLoading ? <LoadingBlock label="Loading cases" rows={4} /> : null}
        {cases.isError ? (
          <ErrorState
            error={cases.error}
            title="Cases are unavailable"
            onRetry={() => void cases.refetch()}
          />
        ) : null}
        {cases.data && cases.data.items.length === 0 ? (
          <EmptyState
            title="Nothing here yet"
            message="Start a case. Link evidence, run correlation, get a model read — then make the call yourself."
            action={
              <Link className="button button-primary" to="/cases">
                Open a case
              </Link>
            }
          />
        ) : null}
        {cases.data && cases.data.items.length > 0 ? (
          <div className="case-list">
            {cases.data.items.map((item) => (
              <Link className="case-list-item" key={item.id} to={`/cases/${item.id}`}>
                <div>
                  <strong>{item.title}</strong>
                  <small>
                    {shortId(item.id)} · updated {formatDateTime(item.updated_at)}
                  </small>
                </div>
                <div className="case-list-badges">
                  <SeverityBadge severity={item.severity} />
                  <CaseStatusBadge status={item.status} />
                </div>
              </Link>
            ))}
          </div>
        ) : null}
      </section>
    </div>
  );
}
