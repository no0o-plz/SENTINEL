import { useState, type FormEvent } from "react";

import {
  useKnowledgeDocumentsQuery,
  useKnowledgeSearchQuery,
} from "../api/queries";
import type { KnowledgeSourceType } from "../api/types";
import { Badge } from "../components/Badge";
import { EmptyState, ErrorState, LoadingBlock } from "../components/Feedback";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { Pagination } from "../components/Pagination";
import { CodeValue, ExternalLink, TextValue } from "../components/Value";
import {
  formatDateTime,
  formatNumber,
  formatSimilarity,
  humanize,
} from "../lib/format";

const PAGE_SIZE = 20;
const sourceTypes: Array<{ value: KnowledgeSourceType; label: string }> = [
  { value: "mitre", label: "MITRE ATT&CK" },
  { value: "wazuh", label: "Wazuh" },
  { value: "microsoft", label: "Microsoft" },
  { value: "linux", label: "Linux" },
  { value: "playbook", label: "Playbook" },
  { value: "other", label: "Other" },
];

interface SearchState {
  q: string;
  limit: number;
  sourceType?: KnowledgeSourceType;
}

export function KnowledgePage() {
  const [q, setQ] = useState("");
  const [searchLimit, setSearchLimit] = useState("5");
  const [searchSourceType, setSearchSourceType] = useState<KnowledgeSourceType | "">("");
  const [searchState, setSearchState] = useState<SearchState>({ q: "", limit: 5 });
  const [searchError, setSearchError] = useState<string | null>(null);

  const [documentSourceType, setDocumentSourceType] = useState<KnowledgeSourceType | "">("");
  const [publisherInput, setPublisherInput] = useState("");
  const [publisher, setPublisher] = useState("");
  const [documentOffset, setDocumentOffset] = useState(0);

  const search = useKnowledgeSearchQuery(searchState, searchState.q.trim().length > 0);
  const documents = useKnowledgeDocumentsQuery({
    limit: PAGE_SIZE,
    offset: documentOffset,
    sourceType: documentSourceType || undefined,
    publisher: publisher || undefined,
  });

  function submitSearch(event: FormEvent) {
    event.preventDefault();
    const query = q.trim();
    if (!query) {
      setSearchError("Enter a knowledge search query.");
      return;
    }
    setSearchError(null);
    setSearchState({
      q: query,
      limit: Number(searchLimit),
      sourceType: searchSourceType || undefined,
    });
  }

  function submitPublisher(event: FormEvent) {
    event.preventDefault();
    setPublisher(publisherInput.trim());
    setDocumentOffset(0);
  }

  return (
    <div className="page-stack">
      <PageHeader
        eyebrow="Retrieval"
        title="Knowledge base"
        description="Search the active local embedding set and inspect document provenance. Retrieved text remains untrusted context."
      />

      <section className="panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">Semantic search</p>
            <h2>Search knowledge</h2>
          </div>
          <Badge tone="info">Ollama embeddings</Badge>
        </div>
        <form className="filter-bar filter-bar-flush" onSubmit={submitSearch}>
          <label className="filter-grow">
            <span>Query</span>
            <input
              maxLength={512}
              onChange={(event) => setQ(event.target.value)}
              placeholder="PowerShell parent-child process behavior"
              value={q}
            />
          </label>
          <label>
            <span>Results</span>
            <select
              onChange={(event) => setSearchLimit(event.target.value)}
              value={searchLimit}
            >
              <option value="5">5</option>
              <option value="10">10</option>
              <option value="20">20</option>
            </select>
          </label>
          <label>
            <span>Source type</span>
            <select
              onChange={(event) =>
                setSearchSourceType(event.target.value as KnowledgeSourceType | "")
              }
              value={searchSourceType}
            >
              <option value="">Any source</option>
              {sourceTypes.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </select>
          </label>
          <div className="filter-actions">
            <button className="button button-primary" type="submit">
              <Icon name="search" size={16} />
              Search
            </button>
          </div>
          {searchError ? <p className="form-error filter-span">{searchError}</p> : null}
        </form>

        {!searchState.q ? (
          <p className="muted">
            Enter a query to search the active knowledge embedding set.
          </p>
        ) : null}
        {search.isLoading ? <LoadingBlock label="Searching knowledge" rows={4} /> : null}
        {search.isError ? (
          <ErrorState
            error={search.error}
            title="Knowledge search is unavailable"
            onRetry={() => void search.refetch()}
          />
        ) : null}
        {search.data ? (
          <>
            <div className="search-meta">
              <span>
                {formatNumber(search.data.returned)} result(s) from{" "}
                {formatNumber(search.data.scanned_chunks)} scanned chunk(s)
              </span>
              <span>
                {search.data.embedding_model} · {search.data.embedding_dim} dimensions
              </span>
            </div>
            {search.data.items.length === 0 ? (
              <EmptyState
                title="No knowledge matches"
                message="Try a broader query or confirm that knowledge documents have been ingested and embedded."
              />
            ) : (
              <div className="knowledge-results">
                {search.data.items.map((item) => (
                  <article className="knowledge-result" key={item.chunk_id}>
                    <div className="knowledge-heading">
                      <div>
                        <span className="eyebrow">
                          {humanize(item.source_type)} · {item.publisher}
                        </span>
                        <h3>{item.title}</h3>
                        <small>
                          {item.source_key} · version {item.version_number}
                          {item.version_label ? ` (${item.version_label})` : ""}
                        </small>
                      </div>
                      <Badge tone="success">{formatSimilarity(item.similarity)}</Badge>
                    </div>
                    <p className="knowledge-content">{item.content}</p>
                    <div className="knowledge-footer">
                      <CodeValue value={item.chunk_id} copy>
                        Chunk {item.chunk_id.slice(0, 12)}…
                      </CodeValue>
                      <ExternalLink href={item.source_url}>Source</ExternalLink>
                    </div>
                  </article>
                ))}
              </div>
            )}
          </>
        ) : null}
      </section>

      <section className="panel panel-flush">
        <div className="panel-heading panel-heading-padded">
          <div>
            <p className="eyebrow">Local corpus</p>
            <h2>Documents</h2>
          </div>
          <form className="inline-form" onSubmit={submitPublisher}>
            <label>
              <span className="sr-only">Publisher filter</span>
              <input
                onChange={(event) => setPublisherInput(event.target.value)}
                placeholder="Filter by publisher"
                value={publisherInput}
              />
            </label>
            <button className="button button-secondary button-compact" type="submit">
              Apply
            </button>
          </form>
        </div>
        <div className="filter-bar document-filter">
          <label>
            <span>Source type</span>
            <select
              onChange={(event) => {
                setDocumentSourceType(event.target.value as KnowledgeSourceType | "");
                setDocumentOffset(0);
              }}
              value={documentSourceType}
            >
              <option value="">Any source</option>
              {sourceTypes.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </select>
          </label>
          {publisher ? (
            <button
              className="button button-secondary button-compact"
              onClick={() => {
                setPublisherInput("");
                setPublisher("");
                setDocumentOffset(0);
              }}
              type="button"
            >
              Clear publisher
            </button>
          ) : null}
        </div>
        {documents.isLoading ? <LoadingBlock label="Loading knowledge documents" /> : null}
        {documents.isError ? (
          <ErrorState
            error={documents.error}
            title="Knowledge documents are unavailable"
            onRetry={() => void documents.refetch()}
          />
        ) : null}
        {documents.data && documents.data.items.length === 0 ? (
          <EmptyState
            title="No knowledge documents"
            message="Ingest a local manifest with the sentinel CLI to populate the knowledge base."
          />
        ) : null}
        {documents.data && documents.data.items.length > 0 ? (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Document</th>
                    <th>Type</th>
                    <th>Version</th>
                    <th>Chunks</th>
                    <th>Ingested</th>
                    <th>Source</th>
                  </tr>
                </thead>
                <tbody>
                  {documents.data.items.map((document) => (
                    <tr key={document.id}>
                      <td>
                        <strong>{document.title}</strong>
                        <small className="table-subtext">
                          {document.source_key} · {document.publisher}
                        </small>
                      </td>
                      <td>
                        <Badge tone="neutral">{humanize(document.source_type)}</Badge>
                      </td>
                      <td>
                        {document.version_number}
                        {document.version_label ? (
                          <small className="table-subtext">{document.version_label}</small>
                        ) : null}
                      </td>
                      <td>{formatNumber(document.chunk_count)}</td>
                      <td>{formatDateTime(document.ingested_at)}</td>
                      <td>
                        {document.source_url ? (
                          <ExternalLink href={document.source_url}>Open</ExternalLink>
                        ) : (
                          <TextValue value={null} />
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination
              pagination={documents.data.pagination}
              onOffsetChange={setDocumentOffset}
            />
          </>
        ) : null}
      </section>
    </div>
  );
}
