import type {
  AlertCreatePayload,
  AlertDetail,
  AlertImportResult,
  AlertPublic,
  AnalyticsSummary,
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
  return response.json() as Promise<T>;
}

export const api = {
  listAlerts(params?: {
    severity?: string;
    status?: "all" | "open" | "triaged";
    search?: string;
    detection_tool?: string;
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
    const qs = query.toString();
    return request<AlertPublic[]>(`/api/alerts${qs ? `?${qs}` : ""}`);
  },

  getAlert(alertId: number): Promise<AlertDetail> {
    return request<AlertDetail>(`/api/alerts/${alertId}`);
  },

  lookupIoc(alertId: number, iocId: string): Promise<ThreatIntelReport> {
    return request<ThreatIntelReport>(`/api/alerts/${alertId}/lookup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ioc_id: iocId }),
    });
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
  }): Promise<TicketEvaluation> {
    return request<TicketEvaluation>("/api/tickets", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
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
