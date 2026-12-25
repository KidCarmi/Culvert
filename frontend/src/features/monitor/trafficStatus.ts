// Request-log status presentation for the Traffic console. The statuses are
// the ones the proxy already stamps on a request-log row (proxy.go,
// proxy_http.go, proxy_tunnel.go, cdr_proxy.go, decryption_metrics.go); this
// table only EXPLAINS an outcome that was already decided — it never feeds
// back into enforcement. A status that is not listed here stays neutral with
// no stated meaning: an unknown outcome is never labelled as a known cause.
import type { Status } from "../../design-system/primitives";

interface TrafficStatusInfo {
  readonly tone: Status;
  /** One-line, cause-level meaning shown in the row detail ("" = none). */
  readonly meaning: string;
}

const TRAFFIC_STATUS: Readonly<Record<string, TrafficStatusInfo>> = {
  OK: { tone: "ok", meaning: "" },
  BLOCKED: { tone: "critical", meaning: "" },
  POLICY_BLOCK: { tone: "critical", meaning: "" },
  POLICY_DEFAULT_DENY: { tone: "critical", meaning: "" },
  AUTH_FAIL: { tone: "warn", meaning: "" },
  RATE_LIMITED: { tone: "warn", meaning: "" },
  IP_BLOCKED: { tone: "critical", meaning: "" },
  POLICY_DROP: {
    tone: "critical",
    meaning: "A policy rule with a Drop action matched; see the Rule column.",
  },
  THREAT_BLOCKED: {
    tone: "critical",
    meaning:
      "Blocked by the threat-intelligence check; the Rule column names the feed source.",
  },
  FILE_BLOCKED: {
    tone: "critical",
    meaning:
      "Blocked by file-type control (extension, file profile or detected file type).",
  },
  SCAN_BLOCKED: {
    tone: "critical",
    meaning:
      "Blocked by the content scan (antivirus/YARA verdict or scan limits), not by an access rule.",
  },
  SCAN_INCOMPLETE: {
    tone: "warn",
    meaning:
      "Not a block: this response was forwarded without a completed content inspection. It follows the allow row of the same request (same client, host and rule); Content inspection below says why.",
  },
  POLYGLOT_BLOCKED: {
    tone: "critical",
    meaning:
      "Blocked: the file content matched polyglot (multi-format) detection.",
  },
  DPI_BLOCKED: {
    tone: "critical",
    meaning: "Blocked by a deep-inspection content pattern.",
  },
  CDR_BLOCKED: {
    tone: "critical",
    meaning: "Blocked by content disarm & reconstruction (CDR).",
  },
  CDR_ERROR: {
    tone: "warn",
    meaning:
      "CDR could not process this content and passed it on unmodified (fail-open) to the remaining inspection, which may still have blocked it. This row is not a block; clear the status filter to see a later DPI or antivirus block for the same request.",
  },
  DECRYPT_FAILED: {
    tone: "warn",
    meaning:
      "The TLS decryption handshake failed, so this session was not inspected. See the Decryption failure category.",
  },
};

export function trafficStatusTone(status: string): Status {
  return TRAFFIC_STATUS[status]?.tone ?? "neutral";
}

/** "" when the meaning is self-evident or the status is not known. */
export function trafficStatusMeaning(status: string): string {
  return TRAFFIC_STATUS[status]?.meaning ?? "";
}

/** Statuses offered by the Status filter (exact match on the server). */
export const TRAFFIC_STATUS_FILTERS: readonly string[] = [
  "OK",
  "BLOCKED",
  "POLICY_BLOCK",
  "POLICY_DEFAULT_DENY",
  "POLICY_DROP",
  "AUTH_FAIL",
  "RATE_LIMITED",
  "IP_BLOCKED",
  "THREAT_BLOCKED",
  "FILE_BLOCKED",
  "SCAN_BLOCKED",
  "SCAN_INCOMPLETE",
  "POLYGLOT_BLOCKED",
  "DPI_BLOCKED",
  "CDR_BLOCKED",
  "CDR_ERROR",
  "DECRYPT_FAILED",
];

// Content-inspection outcome of a request-log row (the row's `inspection`
// field). The proxy stamps it only on a row written after the body-scan stage;
// this table EXPLAINS that recorded outcome and decides nothing. An absent
// value means the row does not record one (it was written before the body was
// fetched, or predates the field) — it is never presented as "clean". A value
// this table does not know is shown verbatim with no invented meaning.
const TRAFFIC_INSPECTION: Readonly<Record<string, string>> = {
  scanned_clean: "Scanned — no engine matched",
  scanned_partial:
    "Partly scanned — the scan window was clean; the rest of the body was forwarded unscanned",
  blocked: "Blocked by content inspection",
  failed_closed:
    "Refused — the scan did not finish (time budget or scanner capacity)",
  failed_open:
    "Forwarded unscanned — a scan engine was unavailable (fail-open)",
  skipped_size: "Forwarded unscanned — larger than the scan window",
  skipped_type:
    "Forwarded unscanned — no enabled engine inspects this content type",
  skipped_disabled: "Forwarded unscanned — body scanning is not enabled",
  skipped_excluded:
    "Forwarded unscanned — host or content hash is on the scan exclusions list",
  not_applicable: "No response body to inspect",
};

/** Row-detail text for a recorded inspection outcome; "" when none is recorded. */
export function trafficInspectionMeaning(inspection: string): string {
  if (inspection === "") return "";
  const known = TRAFFIC_INSPECTION[inspection];
  return known === undefined ? inspection : `${known} (${inspection})`;
}
