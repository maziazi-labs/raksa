// Generated from openapi.json by `npm run api:types`. Do not edit by hand.

/** BanditFinding */
export interface BanditFinding {
  /** File */
  file: string;
  /** Line */
  line: number;
  /** Test Id */
  test_id: string;
  /** Severity */
  severity: "LOW" | "MEDIUM" | "HIGH";
  /** Confidence */
  confidence: "LOW" | "MEDIUM" | "HIGH";
  /** Message */
  message: string;
}

/** DocGroup */
export interface DocGroup {
  /** Title */
  title: string;
  /** Pages */
  pages: DocLink[];
}

/** DocLink */
export interface DocLink {
  /** Title */
  title: string;
  /** Path */
  path: string;
}

/** DocPage */
export interface DocPage {
  /** Title */
  title: string;
  /** Description */
  description: string;
  /** Markdown */
  markdown: string;
  /** Source */
  source: "github" | "cache";
  /**
   * Fetched At
   * @format date-time
   */
  fetched_at: string;
}

/** DocsMenu */
export interface DocsMenu {
  /** Groups */
  groups: DocGroup[];
}

/** DualOracleResult */
export interface DualOracleResult {
  /** Boot Ok */
  boot_ok: boolean;
  /** Health Status */
  health_status: number;
  /** Exploit Blocked */
  exploit_blocked: boolean;
  /** Canary Leaked */
  canary_leaked: boolean;
  /** Smoke Tests Passed */
  smoke_tests_passed: boolean;
  /**
   * Promoted Smoke Count
   * @min 0
   */
  promoted_smoke_count: number;
  /** Failure Reason */
  failure_reason?: string | null;
}

/**
 * EndpointInfo
 * A route found in the source.
 */
export interface EndpointInfo {
  /** File */
  file: string;
  /** Line */
  line: number;
  /** Method */
  method: string;
  /** Path */
  path: string;
  /** Handler */
  handler: string;
  /** Params */
  params?: string[];
  /** Auth Dependencies */
  auth_dependencies?: string[];
}

/**
 * FixtureSummary
 * What the picker may show. The expected verdict and the attack plan stay server-side.
 */
export interface FixtureSummary {
  /** Id */
  id: string;
  /** Title */
  title: string;
  /** Summary */
  summary: string;
  /** Vuln Class */
  vuln_class: "idor" | "sqli" | "cmdi" | "path_traversal" | null;
  /** Source */
  source: string;
}

/** HTTPValidationError */
export interface HTTPValidationError {
  /** Detail */
  detail?: ValidationError[];
}

/** HttpRequestSpec */
export interface HttpRequestSpec {
  /** Method */
  method: string;
  /** Path */
  path: string;
  /** Headers */
  headers?: Record<string, string>;
  /** Query */
  query?: Record<string, string>;
  /** Body */
  body?: Record<string, any> | null;
}

/**
 * HttpTranscript
 * One HTTP exchange, as proof.
 *
 * The headers and the body are the redacted ones: secrets and canaries must
 * never reach a transcript, a report or a dashboard. The producer is
 * responsible for redacting before it builds this model.
 */
export interface HttpTranscript {
  request: HttpRequestSpec;
  /**
   * Status
   * @min 100
   * @max 599
   */
  status: number;
  /** Headers */
  headers?: Record<string, string>;
  /**
   * Body
   * @default ""
   */
  body?: string;
  /** Phase */
  phase: "baseline" | "exploit" | "verify";
  /** Vuln Class */
  vuln_class?: "idor" | "sqli" | "cmdi" | "path_traversal" | null;
}

/**
 * ImpactCard
 * The explanation shown to a developer with no security background.
 */
export interface ImpactCard {
  /** Risk Plain English */
  risk_plain_english: string;
  /** Sandbox Proof Summary */
  sandbox_proof_summary: string;
  /** Why Fix Is Safe */
  why_fix_is_safe: string;
}

/**
 * ScanRequest
 * What a client may send: a target, and nothing that configures the scan.
 */
export interface ScanRequest {
  bundle?: TargetBundle | null;
  /** Fixture Id */
  fixture_id?: string | null;
}

/** ScanResponse */
export interface ScanResponse {
  /** Scan Id */
  scan_id: string;
  /** Status */
  status: "QUEUED" | "RUNNING" | "COMPLETED" | "FAILED";
  /** Execution Mode */
  execution_mode?:
    | "LIVE_DOCKER_SANDBOX"
    | "LIVE_DAYTONA_SANDBOX"
    | "DEGRADED_STATIC_ONLY"
    | null;
  /** Verdict */
  verdict?:
    | "PASS_NO_EXPLOIT_CONFIRMED"
    | "BLOCKED_EXPLOIT_CONFIRMED"
    | "PATCHED_VERIFIED"
    | "NEEDS_HUMAN_REVIEW"
    | "ERROR_DEGRADED"
    | null;
  /** Degraded Reason */
  degraded_reason?:
    | "UNSUPPORTED_DEPENDENCIES"
    | "SANDBOX_BOOT_ERROR"
    | "UNSEEDABLE_DYNAMIC_CHECK"
    | "SANDBOX_UNAVAILABLE"
    | "LLM_PROVIDER_ERROR"
    | "SCAN_TIMEOUT"
    | null;
  /** Stages */
  stages?: StageTrace[];
  static_result?: StaticScanResult | null;
  impact_card?: ImpactCard | null;
  /** Unified Diff */
  unified_diff?: string | null;
  oracle_result?: DualOracleResult | null;
  /** Run Digest */
  run_digest?: string | null;
  /** Transcripts */
  transcripts?: HttpTranscript[];
  /** Unresolved Sinks */
  unresolved_sinks?: SinkInfo[];
  /** Review Reason */
  review_reason?: string | null;
}

/**
 * SinkInfo
 * A dangerous call that untrusted input may reach.
 */
export interface SinkInfo {
  /** File */
  file: string;
  /** Line */
  line: number;
  /** Vuln Class */
  vuln_class: "idor" | "sqli" | "cmdi" | "path_traversal";
  /** Call */
  call: string;
  /** Handler */
  handler?: string | null;
}

/** StageTrace */
export interface StageTrace {
  /** Stage */
  stage: "recon" | "attack" | "remediation" | "verification" | "ledger";
  /** Status */
  status: "PENDING" | "RUNNING" | "COMPLETED" | "SKIPPED" | "FAILED";
  /** Latency Ms */
  latency_ms?: number | null;
  /** Model */
  model?: string | null;
  /** Input Tokens */
  input_tokens?: number | null;
  /** Output Tokens */
  output_tokens?: number | null;
  /** Detail */
  detail?: string | null;
}

/** StaticScanResult */
export interface StaticScanResult {
  /** Endpoints */
  endpoints?: EndpointInfo[];
  /** Dangerous Sinks */
  dangerous_sinks?: SinkInfo[];
  /** Bandit Findings */
  bandit_findings?: BanditFinding[];
  /** Missing Deps */
  missing_deps?: string[];
}

/**
 * TargetBundle
 * The source code under test.
 */
export interface TargetBundle {
  /** Files */
  files: Record<string, string>;
  /** Entry File */
  entry_file: string;
  /** Changed Lines */
  changed_lines?: Record<string, number[]> | null;
  /** Fixture Id */
  fixture_id?: string | null;
}

/** ValidationError */
export interface ValidationError {
  /** Location */
  loc: (string | number)[];
  /** Message */
  msg: string;
  /** Error Type */
  type: string;
  /** Input */
  input?: any;
  /** Context */
  ctx?: object;
}
