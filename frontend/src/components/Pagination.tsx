import type { Pagination as PaginationData } from "../api/types";
import { formatNumber } from "../lib/format";
import { Icon } from "./Icon";

export function Pagination({
  pagination,
  onOffsetChange,
}: {
  pagination: PaginationData;
  onOffsetChange: (offset: number) => void;
}) {
  const start = pagination.total === 0 ? 0 : pagination.offset + 1;
  const end = pagination.offset + pagination.returned;
  const canGoBack = pagination.offset > 0;
  const canGoForward = end < pagination.total;

  return (
    <div className="pagination">
      <p>
        Showing {formatNumber(start)}–{formatNumber(end)} of{" "}
        {formatNumber(pagination.total)}
      </p>
      <div className="pagination-actions">
        <button
          className="button button-secondary button-compact"
          disabled={!canGoBack}
          onClick={() => onOffsetChange(Math.max(0, pagination.offset - pagination.limit))}
          type="button"
        >
          <Icon name="chevronLeft" size={16} />
          Previous
        </button>
        <button
          className="button button-secondary button-compact"
          disabled={!canGoForward}
          onClick={() => onOffsetChange(pagination.offset + pagination.limit)}
          type="button"
        >
          Next
          <Icon name="chevronRight" size={16} />
        </button>
      </div>
    </div>
  );
}
