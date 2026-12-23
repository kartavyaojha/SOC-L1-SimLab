import { useMemo, useState } from "react";
import { analyzeEmailHeaders, decodeBase64Smart, defangText, extractIocs, refangText } from "../utils/decoders";

const SAMPLE_PS = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAiAGgAdAB0AHAAOgAvAC8AaQBuAHYAbwBpAGMAZQAtAHAAbwByAHQAYQBsAC0AdgBlAHIAaQBmAHkALgBlAHgAYQBtAHAAbABlAC8AcwB0AGEAZwBlADIALgBwAHMAMQAiACkA";

const SAMPLE_HEADERS = `Delivered-To: nina.patel@acme-corp.com
Received: from vps-relay-44.invoice-portal-verify.example (198.51.100.77) by mx.acme-corp.com; 2025-08-01 15:10 +0000
From: "Acme Billing Desk" <billing@acme-corp.com>
Return-Path: <bounce@invoice-portal-verify.example>
Reply-To: accounts@invoice-portal-verify.example
Subject: Action Required: Overdue Invoice #88412
Authentication-Results: mx.acme-corp.com; spf=fail (domain mismatch); dkim=none; dmarc=fail action=none header.from=acme-corp.com`;

const SAMPLE_DEFANG = `Alert hit on https://invoice-portal-verify.example/inv884 from 198.51.100.77
CVE-2023-40404 targeted exch01; contact billing@acme-corp.com
SHA256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08`;

export function ToolkitPage() {
  const [tab, setTab] = useState<"b64" | "headers" | "iocs">("b64");
  const [b64Input, setB64Input] = useState("");
  const [headerInput, setHeaderInput] = useState("");
  const [iocInput, setIocInput] = useState("");
  const [defangMode, setDefangMode] = useState<"defang" | "refang">("defang");

  const b64Result = useMemo(() => (b64Input.trim() ? decodeBase64Smart(b64Input) : null), [b64Input]);
  const headerResult = useMemo(() => (headerInput.trim() ? analyzeEmailHeaders(headerInput) : null), [headerInput]);
  const extracted = useMemo(() => (iocInput.trim() ? extractIocs(iocInput) : null), [iocInput]);
  const transformed = useMemo(
    () => (iocInput.trim() ? (defangMode === "defang" ? defangText(iocInput) : refangText(iocInput)) : ""),
    [iocInput, defangMode]
  );

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Artifact Decoders</h1>
          <p className="page-subtitle">
            Offline client-side utilities for decoding PowerShell payloads, inspecting SMTP headers, and safely defanging or extracting IOCs.
          </p>
        </div>
      </div>

      <div className="panel">
        <div className="workbench-tabs" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "b64"}
            className={`tab-btn ${tab === "b64" ? "active" : ""}`}
            onClick={() => setTab("b64")}
          >
            Base64 / PowerShell Decoder
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "headers"}
            className={`tab-btn ${tab === "headers" ? "active" : ""}`}
            onClick={() => setTab("headers")}
          >
            Email Header Analyzer
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "iocs"}
            className={`tab-btn ${tab === "iocs" ? "active" : ""}`}
            onClick={() => setTab("iocs")}
          >
            IOC Extractor &amp; Defang
          </button>
        </div>

        {tab === "b64" && (
          <div style={{ display: "flex", flexDirection: "column", gap: "0.85rem" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
              <span className="muted" style={{ fontSize: "0.84rem" }}>
                Auto-detects Windows PowerShell <code>-EncodedCommand</code> (UTF-16LE) and standard UTF-8 Base64.
              </span>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setB64Input(SAMPLE_PS)}>
                Load sample payload
              </button>
            </div>
            <textarea
              className="textarea"
              rows={4}
              placeholder="Paste raw Base64 string (without -EncodedCommand flag)..."
              value={b64Input}
              onChange={(e) => setB64Input(e.target.value)}
            />
            {b64Result && ("error" in b64Result ? (
              <div className="feedback-banner incorrect">{b64Result.error}</div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: "0.65rem" }}>
                <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
                  <span className="badge badge-neutral">Encoding: {b64Result.mode}</span>
                  {b64Result.flags.map((f) => (
                    <span key={f} className="badge badge-high">{f}</span>
                  ))}
                  {b64Result.flags.length === 0 && (
                    <span className="badge badge-ok">No risky keywords matched</span>
                  )}
                </div>
                <div className="terminal-block">{b64Result.decoded}</div>
              </div>
            ))}
          </div>
        )}

        {tab === "headers" && (
          <div style={{ display: "flex", flexDirection: "column", gap: "0.85rem" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
              <span className="muted" style={{ fontSize: "0.84rem" }}>
                Checks <code>From</code> vs <code>Return-Path</code> / <code>Reply-To</code> alignment and parses SPF, DKIM, and DMARC results.
              </span>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setHeaderInput(SAMPLE_HEADERS)}>
                Load phishing sample
              </button>
            </div>
            <textarea
              className="textarea"
              rows={7}
              placeholder="Paste raw SMTP email headers..."
              value={headerInput}
              onChange={(e) => setHeaderInput(e.target.value)}
            />
            {headerResult && (
              <div style={{ display: "flex", flexDirection: "column", gap: "0.75rem" }}>
                <div className="telemetry-grid">
                  <div className="telemetry-item">
                    <div className="telemetry-label">SPF</div>
                    <div className="telemetry-val">
                      <span className={`badge ${headerResult.spf === "pass" ? "badge-ok" : "badge-critical"}`}>
                        {headerResult.spf.toUpperCase()}
                      </span>
                    </div>
                  </div>
                  <div className="telemetry-item">
                    <div className="telemetry-label">DKIM</div>
                    <div className="telemetry-val">
                      <span className={`badge ${headerResult.dkim === "pass" ? "badge-ok" : "badge-high"}`}>
                        {headerResult.dkim.toUpperCase()}
                      </span>
                    </div>
                  </div>
                  <div className="telemetry-item">
                    <div className="telemetry-label">DMARC</div>
                    <div className="telemetry-val">
                      <span className={`badge ${headerResult.dmarc === "pass" ? "badge-ok" : "badge-critical"}`}>
                        {headerResult.dmarc.toUpperCase()}
                      </span>
                    </div>
                  </div>
                  <div className="telemetry-item">
                    <div className="telemetry-label">Domain alignment</div>
                    <div className="telemetry-val">
                      <span className={`badge ${headerResult.domainMismatch ? "badge-critical" : "badge-ok"}`}>
                        {headerResult.domainMismatch ? "Mismatch" : "Aligned"}
                      </span>
                    </div>
                  </div>
                </div>
                {headerResult.warnings.length > 0 ? (
                  <div className="feedback-banner incorrect">
                    <strong style={{ display: "block", marginBottom: "0.35rem" }}>Flags detected</strong>
                    <ul style={{ margin: 0, paddingLeft: "1.15rem", fontSize: "0.84rem" }}>
                      {headerResult.warnings.map((w) => (
                        <li key={w}>{w}</li>
                      ))}
                    </ul>
                  </div>
                ) : (
                  <div className="feedback-banner correct">Headers passed alignment and sender authentication checks.</div>
                )}
              </div>
            )}
          </div>
        )}

        {tab === "iocs" && (
          <div style={{ display: "flex", flexDirection: "column", gap: "0.85rem" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
              <div className="segmented">
                <button
                  type="button"
                  className={`seg-btn ${defangMode === "defang" ? "active" : ""}`}
                  onClick={() => setDefangMode("defang")}
                >
                  Defang for tickets
                </button>
                <button
                  type="button"
                  className={`seg-btn ${defangMode === "refang" ? "active" : ""}`}
                  onClick={() => setDefangMode("refang")}
                >
                  Refang
                </button>
              </div>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setIocInput(SAMPLE_DEFANG)}>
                Load sample text
              </button>
            </div>
            <textarea
              className="textarea"
              rows={5}
              placeholder="Paste raw logs, alert notes, or email bodies..."
              value={iocInput}
              onChange={(e) => setIocInput(e.target.value)}
            />
            {transformed && (
              <div>
                <div className="telemetry-label" style={{ marginBottom: "0.35rem" }}>
                  {defangMode === "defang" ? "Safe defanged output" : "Refanged output"}
                </div>
                <div className="terminal-block">{transformed}</div>
              </div>
            )}
            {extracted && (
              <div className="telemetry-grid">
                {[
                  ["IPv4 Addresses", extracted.ips],
                  ["URLs", extracted.urls],
                  ["Domains", extracted.domains],
                  ["Hashes (MD5/SHA)", extracted.hashes],
                  ["CVEs", extracted.cves],
                  ["Email Addresses", extracted.emails],
                ].map(([label, items]) => (
                  <div key={label as string} className="telemetry-item">
                    <div className="telemetry-label">
                      {label as string} ({(items as string[]).length})
                    </div>
                    <div className="telemetry-val" style={{ fontSize: "0.76rem" }}>
                      {(items as string[]).length > 0 ? (items as string[]).join("\n") : "None"}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
