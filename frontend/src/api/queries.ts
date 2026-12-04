import { keepPreviousData, useQuery } from "@tanstack/react-query";

import { apiGet } from "./client";
import type {
  AlertsResponse,
  CaseDetail,
  CaseListResponse,
  CaseReportHistoryResponse,
  CaseReportRead,
  CaseSeverity,
  CaseStatus,
  CaseTimelineResponse,
  EndpointsResponse,
  HealthResponse,
  KnowledgeDocumentListResponse,
  KnowledgeSearchResponse,
  KnowledgeSourceType,
} from "./types";

export interface PageParams {
  limit: number;
  offset: number;
}

export interface CaseListQuery extends PageParams {
  status?: CaseStatus;
  severity?: CaseSeverity;
}

export interface AlertListQuery extends PageParams {
  agentId?: string;
  minLevel?: number;
}

export interface KnowledgeDocumentQuery extends PageParams {
  sourceType?: KnowledgeSourceType;
  publisher?: string;
}

export interface KnowledgeSearchQuery {
  q: string;
  limit: number;
  sourceType?: KnowledgeSourceType;
}

export const queryKeys = {
  health: ["health"] as const,
  cases: (params: CaseListQuery) => ["cases", params] as const,
  case: (caseId: string) => ["case", caseId] as const,
  timeline: (caseId: string, params: PageParams) =>
    ["case", caseId, "timeline", params] as const,
  report: (caseId: string) => ["case", caseId, "report"] as const,
  reportHistory: (caseId: string) => ["case", caseId, "reports"] as const,
  endpoints: (params: PageParams) => ["endpoints", params] as const,
  alerts: (params: AlertListQuery) => ["alerts", params] as const,
  knowledgeDocuments: (params: KnowledgeDocumentQuery) =>
    ["knowledge", "documents", params] as const,
  knowledgeSearch: (params: KnowledgeSearchQuery) =>
    ["knowledge", "search", params] as const,
};

export function useHealthQuery() {
  return useQuery({
    queryKey: queryKeys.health,
    queryFn: ({ signal }) => apiGet<HealthResponse>("/api/health", undefined, signal),
    refetchInterval: 30_000,
    retry: 1,
  });
}

export function useCasesQuery(params: CaseListQuery) {
  return useQuery({
    queryKey: queryKeys.cases(params),
    queryFn: ({ signal }) =>
      apiGet<CaseListResponse>(
        "/api/cases",
        {
          limit: params.limit,
          offset: params.offset,
          status: params.status,
          severity: params.severity,
        },
        signal,
      ),
    placeholderData: keepPreviousData,
  });
}

export function useCaseQuery(caseId: string | undefined) {
  return useQuery({
    queryKey: queryKeys.case(caseId ?? ""),
    queryFn: ({ signal }) =>
      apiGet<CaseDetail>(`/api/cases/${encodeURIComponent(caseId ?? "")}`, undefined, signal),
    enabled: Boolean(caseId),
  });
}

export function useCaseTimelineQuery(
  caseId: string | undefined,
  params: PageParams,
) {
  return useQuery({
    queryKey: queryKeys.timeline(caseId ?? "", params),
    queryFn: ({ signal }) =>
      apiGet<CaseTimelineResponse>(
        `/api/cases/${encodeURIComponent(caseId ?? "")}/timeline`,
        { limit: params.limit, offset: params.offset },
        signal,
      ),
    enabled: Boolean(caseId),
    placeholderData: keepPreviousData,
  });
}

export function useReportQuery(caseId: string | undefined) {
  return useQuery({
    queryKey: queryKeys.report(caseId ?? ""),
    queryFn: ({ signal }) =>
      apiGet<CaseReportRead>(
        `/api/cases/${encodeURIComponent(caseId ?? "")}/report`,
        undefined,
        signal,
      ),
    enabled: Boolean(caseId),
    retry: false,
  });
}


export function useReportHistoryQuery(caseId: string | undefined) {
  return useQuery({
    queryKey: queryKeys.reportHistory(caseId ?? ""),
    queryFn: ({ signal }) =>
      apiGet<CaseReportHistoryResponse>(
        `/api/cases/${encodeURIComponent(caseId ?? "")}/reports`,
        { limit: 20, offset: 0 },
        signal,
      ),
    enabled: Boolean(caseId),
    retry: false,
  });
}


export function useEndpointsQuery(params: PageParams) {
  return useQuery({
    queryKey: queryKeys.endpoints(params),
    queryFn: ({ signal }) =>
      apiGet<EndpointsResponse>(
        "/api/endpoints",
        { limit: params.limit, offset: params.offset },
        signal,
      ),
    placeholderData: keepPreviousData,
  });
}

export function useAlertsQuery(params: AlertListQuery) {
  return useQuery({
    queryKey: queryKeys.alerts(params),
    queryFn: ({ signal }) =>
      apiGet<AlertsResponse>(
        "/api/wazuh/alerts",
        {
          limit: params.limit,
          offset: params.offset,
          agent_id: params.agentId,
          min_level: params.minLevel,
        },
        signal,
      ),
    placeholderData: keepPreviousData,
  });
}

export function useKnowledgeDocumentsQuery(params: KnowledgeDocumentQuery) {
  return useQuery({
    queryKey: queryKeys.knowledgeDocuments(params),
    queryFn: ({ signal }) =>
      apiGet<KnowledgeDocumentListResponse>(
        "/api/knowledge/documents",
        {
          limit: params.limit,
          offset: params.offset,
          source_type: params.sourceType,
          publisher: params.publisher,
        },
        signal,
      ),
    placeholderData: keepPreviousData,
  });
}

export function useKnowledgeSearchQuery(
  params: KnowledgeSearchQuery,
  enabled: boolean,
) {
  return useQuery({
    queryKey: queryKeys.knowledgeSearch(params),
    queryFn: ({ signal }) =>
      apiGet<KnowledgeSearchResponse>(
        "/api/knowledge/search",
        {
          q: params.q,
          limit: params.limit,
          source_type: params.sourceType,
        },
        signal,
      ),
    enabled: enabled && params.q.trim().length > 0,
  });
}
