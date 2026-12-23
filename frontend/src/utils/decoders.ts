/** Client-side offline SOC L1 artifact decoders & IOC utilities. */

export interface Base64DecodeResult {
  mode: "PowerShell UTF-16LE" | "UTF-8";
  decoded: string;
  flags: string[];
}

export function decodeBase64Smart(input: string): Base64DecodeResult | { error: string } {
  const cleaned = input.trim().replace(/\s+/g, "");
  if (!cleaned) {
    return { error: "Paste a Base64 string or PowerShell -EncodedCommand payload." };
  }
  try {
    const binary = atob(cleaned);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }

    // Detect UTF-16LE (PowerShell -EncodedCommand has null bytes on odd positions for ASCII text)
    let nullCount = 0;
    for (let i = 1; i < bytes.length; i += 2) {
      if (bytes[i] === 0) nullCount += 1;
    }
    const isUtf16Le = bytes.length >= 2 && bytes.length % 2 === 0 && nullCount / (bytes.length / 2) > 0.6;

    const decoder = new TextDecoder(isUtf16Le ? "utf-16le" : "utf-8", { fatal: false });
    const decoded = decoder.decode(bytes);
    const flags: string[] = [];
    const low = decoded.toLowerCase();
    if (low.includes("downloadstring") || low.includes("invoke-webrequest") || low.includes("iwr ") || low.includes("curl")) {
      flags.push("Downloads external payload");
    }
    if (low.includes("iex") || low.includes("invoke-expression")) {
      flags.push("Dynamic code execution (IEX)");
    }
    if (low.includes("http://") || low.includes("https://")) {
      flags.push("Contains embedded URL");
    }
    if (low.includes("start-process") || low.includes("bypass") || low.includes("hidden")) {
      flags.push("Execution / stealth modifier");
    }
    if (low.includes("temp") || low.includes("appdata")) {
      flags.push("References user-writable staging path");
    }
    return {
      mode: isUtf16Le ? "PowerShell UTF-16LE" : "UTF-8",
      decoded,
      flags,
    };
  } catch {
    return { error: "Invalid Base64 input. Remove prefixes like `-EncodedCommand` before decoding." };
  }
}

export interface EmailHeaderAnalysis {
  from: string;
  returnPath: string;
  replyTo: string;
  subject: string;
  receivedFrom: string;
  spf: "pass" | "fail" | "softfail" | "none" | "unknown";
  dkim: "pass" | "fail" | "softfail" | "none" | "unknown";
  dmarc: "pass" | "fail" | "softfail" | "none" | "unknown";
  domainMismatch: boolean;
  warnings: string[];
}

function extractDomain(field: string): string {
  const m = field.match(/@([a-z0-9.-]+\.[a-z]{2,})/i);
  return m ? m[1].toLowerCase() : "";
}

function parseAuthToken(authLine: string, key: "spf" | "dkim" | "dmarc"): "pass" | "fail" | "softfail" | "none" | "unknown" {
  const m = authLine.match(new RegExp(`${key}\\s*=\\s*(pass|fail|softfail|none)`, "i"));
  return m ? (m[1].toLowerCase() as "pass" | "fail" | "softfail" | "none") : "unknown";
}

export function analyzeEmailHeaders(raw: string): EmailHeaderAnalysis {
  const lines = raw.split(/\r?\n/);
  const get = (header: string): string => {
    const prefix = `${header.toLowerCase()}:`;
    const found = lines.find((l) => l.trim().toLowerCase().startsWith(prefix));
    return found ? found.trim().slice(prefix.length).trim() : "";
  };

  const from = get("From");
  const returnPath = get("Return-Path");
  const replyTo = get("Reply-To");
  const subject = get("Subject");
  const receivedFrom = get("Received");
  const auth = get("Authentication-Results");

  const spf = parseAuthToken(auth, "spf");
  const dkim = parseAuthToken(auth, "dkim");
  const dmarc = parseAuthToken(auth, "dmarc");

  const fromDom = extractDomain(from);
  const rpDom = extractDomain(returnPath);
  const replyDom = extractDomain(replyTo);

  const domainMismatch =
    Boolean(fromDom && rpDom && fromDom !== rpDom) ||
    Boolean(fromDom && replyDom && fromDom !== replyDom);

  const warnings: string[] = [];
  if (spf === "fail" || spf === "softfail") warnings.push(`SPF=${spf}: sending IP is not authorized for the envelope domain.`);
  if (dkim === "fail" || dkim === "none") warnings.push(`DKIM=${dkim}: message lacks a valid cryptographic sender signature.`);
  if (dmarc === "fail") warnings.push("DMARC=fail: From header domain failed alignment checks.");
  if (fromDom && rpDom && fromDom !== rpDom) {
    warnings.push(`Return-Path mismatch: From (${fromDom}) ≠ Return-Path (${rpDom}).`);
  }
  if (fromDom && replyDom && fromDom !== replyDom) {
    warnings.push(`Reply-To mismatch: replies divert to ${replyDom}.`);
  }

  return {
    from,
    returnPath,
    replyTo,
    subject,
    receivedFrom,
    spf,
    dkim,
    dmarc,
    domainMismatch,
    warnings,
  };
}

export function defangText(input: string): string {
  return input
    .replace(/https:\/\//gi, "hxxps://")
    .replace(/http:\/\//gi, "hxxp://")
    .replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, "$1.$2.$3[.]$4")
    .replace(/\.(com|net|org|io|ru|xyz|top|info|example|dom)\b/gi, "[.]$1");
}

export function refangText(input: string): string {
  return input
    .replace(/hxxps:\/\//gi, "https://")
    .replace(/hxxp:\/\//gi, "http://")
    .replace(/\[\.\]/g, ".");
}

export interface ExtractedIOCs {
  ips: string[];
  urls: string[];
  domains: string[];
  hashes: string[];
  cves: string[];
  emails: string[];
}

export function extractIocs(input: string): ExtractedIOCs {
  const refanged = refangText(input);
  const uniq = (arr: string[]) => Array.from(new Set(arr.map((s) => s.trim())));
  return {
    ips: uniq(refanged.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? []),
    urls: uniq(refanged.match(/https?:\/\/[^\s"'<>]+/gi) ?? []),
    domains: uniq(refanged.match(/\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|ru|xyz|top|info|example|dom)\b/gi) ?? []),
    hashes: uniq(refanged.match(/\b[a-f0-9]{32,64}\b/gi) ?? []),
    cves: uniq(refanged.match(/CVE-\d{4}-\d{4,7}/gi) ?? []),
    emails: uniq(refanged.match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi) ?? []),
  };
}
