import type {
  AlertCreatePayload,
  AlertDetail,
  AlertImportResult,
  AlertPublic,
  AnalyticsSummary,
  SensorLogRecord,
  ThreatIntelReport,
  TicketEvaluation,
  TicketRecord,
  TriageAction,
} from "../types/soc";

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, init);
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const payload = await response.json();
      if (typeof payload.detail === "string") {
        message = payload.detail;
      } else if (Array.isArray(payload.detail) && payload.detail[0]?.msg) {
        message = payload.detail[0].msg;
      }
    } catch {
      // keep fallback message
    }
    throw new Error(message);
  }
  if (response.status === 204) {
    return undefined as T;
  }
  return response.json() as Promise<T>;
}

export const api = {
  listAlerts(params?: {
    severity?: string;
    status?: "all" | "open" | "triaged";
    search?: string;
    detection_tool?: string;
    campaign_id?: string;
  }): Promise<AlertPublic[]> {
    const query = new URLSearchParams();
    if (params?.severity && params.severity !== "All") {
      query.set("severity", params.severity);
    }
    if (params?.status) {
      query.set("status", params.status);
    }
    if (params?.search?.trim()) {
      query.set("search", params.search.trim());
    }
    if (params?.detection_tool && params.detection_tool !== "All") {
      query.set("detection_tool", params.detection_tool);
    }
    if (params?.campaign_id && params.campaign_id !== "All") {
      query.set("campaign_id", params.campaign_id);
    }
    const qs = query.toString();
    return request<AlertPublic[]>(`/api/alerts${qs ? `?${qs}` : ""}`);
  },

  getAlert(alertId: number): Promise<AlertDetail> {
    return request<AlertDetail>(`/api/alerts/${alertId}`);
  },

  deleteCustomAlert(alertId: number): Promise<void> {
    return request<void>(`/api/alerts/${alertId}`, { method: "DELETE" });
  },

  lookupIoc(alertId: number, iocId: string): Promise<ThreatIntelReport> {
    return request<ThreatIntelReport>(`/api/alerts/${alertId}/lookup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ioc_id: iocId }),
    });
  },

  listLogs(params?: { q?: string; source?: string; level?: string; limit?: number }): Promise<SensorLogRecord[]> {
    const query = new URLSearchParams();
    if (params?.q?.trim()) query.set("q", params.q.trim());
    if (params?.source && params.source !== "All") query.set("source", params.source);
    if (params?.level && params.level !== "All") query.set("level", params.level);
    if (params?.limit) query.set("limit", String(params.limit));
    const qs = query.toString();
    return request<SensorLogRecord[]>(`/api/logs${qs ? `?${qs}` : ""}`);
  },

  createAlert(payload: AlertCreatePayload): Promise<AlertPublic> {
    return request<AlertPublic>("/api/alerts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  importAlertsCsv(file: File): Promise<AlertImportResult> {
    const form = new FormData();
    form.append("file", file);
    return request<AlertImportResult>("/api/alerts/import", {
      method: "POST",
      body: form,
    });
  },

  submitTicket(payload: {
    alert_id: number;
    action: TriageAction;
    notes: string;
    elapsed_seconds?: number;
  }): Promise<TicketEvaluation> {
    return request<TicketEvaluation>("/api/tickets", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  },

  reopenTicket(ticketId: string): Promise<void> {
    return request<void>(`/api/tickets/${ticketId}`, { method: "DELETE" });
  },

  listTickets(): Promise<TicketRecord[]> {
    return request<TicketRecord[]>("/api/tickets");
  },

  getAnalytics(): Promise<AnalyticsSummary> {
    return request<AnalyticsSummary>("/api/analytics");
  },

  resetShift(includeCustomAlerts = false): Promise<Record<string, number>> {
    return request<Record<string, number>>("/api/shift/reset", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ include_custom_alerts: includeCustomAlerts }),
    });
  },
};
