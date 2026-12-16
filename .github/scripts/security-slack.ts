// Posts the Slack messages of the scheduled security scan
// (.github/workflows/scheduled-security-scan.yml, every 3 days and on a manual run) to the
// security channel, through slack.ts. `node .github/scripts/security-slack.ts`.
//
// SLACK_NOTICE picks the message:
// - scan: the scan's results, as an alert, a notice or nothing. One field per part, in
//   groups: images (Trivy over the published tags, Docker Scout over latest),
//   dependencies (the Python audit, cargo audit, cargo deny, the Dependabot alerts and
//   pull requests), secrets (gitleaks, TruffleHog, GitHub secret scanning), code and
//   workflows (GitHub code scanning, zizmor) and the waivers; then the merged findings,
//   worst first, the waivers to fix or renew, and each accepted waiver with its expiry
//   date and its reason.
//   - An alert for a CRITICAL or HIGH finding, a gitleaks finding, a verified secret, an
//     open secret scanning alert, a cargo deny error, a critical, high or error code
//     scanning alert from a tool with no part of its own, a High zizmor finding, a waiver
//     problem, a Dependabot pull request open for more than 7 days, or any part whose job
//     failed, was cancelled or did not run, or whose report is missing, unreadable or
//     incomplete. Such a part is marked :x:. When no scan produced a result, the alert
//     says the run failed.
//   - A notice for anything else found: findings below HIGH, cargo audit and cargo deny
//     warnings, accepted or expiring waivers, waived Dependabot alerts, any other code
//     scanning alert, and zizmor findings below High.
//   - Nothing when the scan found none of these: open Dependabot pull requests alone post
//     nothing.
// - verified-secrets: where each secret TruffleHog verified is (detector, file, line,
//   commit, never the secret). The public log leaves that out, so Slack is the only
//   place it goes.
//
// Input, through the environment:
// - SLACK_NOTICE: scan or verified-secrets.
// - PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL: the security channel's incoming webhook,
//   https://hooks.slack.com/services/..., an organization secret. When it is not set,
//   slack.ts's runStep fails the step on a run of the upstream repository, and skips the
//   post with a notice on a fork's.
// - GITHUB_SERVER_URL, GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_SHA, GITHUB_REF_NAME and
//   GITHUB_EVENT_NAME come from the runner.
// - scan, each job's result: RESOLVE_TAGS_RESULT, TRIVY_RESULT, SCOUT_RESULT,
//   PYTHON_AUDIT_RESULT, CARGO_AUDIT_RESULT, CARGO_DENY_RESULT, DEPENDABOT_ALERTS_RESULT,
//   GITLEAKS_RESULT, TRUFFLEHOG_RESULT and ZIZMOR_RESULT.
// - scan, how the notify job's steps before this one ended: DOWNLOAD_OUTCOME, the download
//   of every job's report into reports/; SUMMARY_OUTCOME, `format_security_report.py
//   --json`; WAIVERS_OUTCOME, `check_waiver_parity.py --json`; CODE_SCANNING_OUTCOME and
//   SECRET_SCANNING_OUTCOME, the reads of the repository's open code scanning and secret
//   scanning alerts. The notify job reads those alerts itself, so that no job uploads them
//   as an artifact, which anyone can download from this public repository. A step that did
//   not succeed makes each file it writes unreadable.
// - scan, the files: SUMMARY_FILE and WAIVERS_FILE, what the summary and the waiver check
//   wrote; CARGO_DENY_FILE and ZIZMOR_FILE, the jobs' reports; CODE_SCANNING_FILE and
//   SECRET_SCANNING_FILE, what the two reads wrote. Each is missing when nothing wrote it.
// - scan, the counts jobs and steps give as outputs, each empty when its job or step
//   stopped before it counted: GITLEAKS_FINDINGS; TRUFFLEHOG_VERIFIED, and
//   TRUFFLEHOG_LOCATIONS_POST, how the post of where they are ended (empty when the job
//   did not get that far); DEPENDABOT_OPEN and DEPENDABOT_OLDEST_DAYS, the open Dependabot
//   pull requests and the oldest one's age in days (dependabot-queue.sh).
// - verified-secrets: LOCATIONS_FILE, which trufflehog-verified.sh writes.
//
// Only the Slack message says what the scan found. This repository's Actions logs are
// public, so no line this script logs names a count, a finding, a secret's type or a link:
// it logs runStep's fixed lines alone, and slack.ts's errors never quote the message.
//
// Exit codes: 0 posted, nothing to post, or no webhook on a fork (a notice); 1 Slack did
// not take the message, PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL is not a Slack webhook,
// or it is not set on the upstream repository; 2 an input is missing or invalid. On 1 or 2,
// for the scan's message the notify job's last step posts that the run failed, without
// this script; for where the verified secrets are, the scan's message says that post
// failed.

import { readFile } from "node:fs/promises";

import {
  type Block,
  codeSpan,
  contextBlock,
  ended,
  type Env,
  escapeMrkdwn,
  fitLines,
  header,
  InputError,
  type Io,
  type JobResult,
  jobResult,
  type Message,
  optionalCount,
  parseHttps,
  plural,
  processIo,
  required,
  type RunContext,
  runContext,
  runStep,
  section,
  type SlackPayload,
} from "./slack.ts";

export const SECRET_NAME = "PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL";
// A Dependabot pull request older than this many days is overdue.
const DEPENDABOT_OVERDUE_DAYS = 7;
const MAX_FINDING_LINES = 10;
const MAX_WAIVER_LINES = 10;
// The tags Trivy scanned: `latest` and the newest release, or those a manual run names.
const MAX_TAG_LINES = 8;
// The alerts a field lists: those that make the run an alert.
const MAX_FIELD_LINES = 5;
// The secret types the secret scanning field names.
const MAX_SECRET_TYPES = 5;
// A longer link is shown as its label alone.
const MAX_URL_CHARS = 500;
// Of the 2000 characters Slack takes in a field, what a list in it may take: the rest is
// for the field's title and the lines around the list.
const FIELD_LIST_CHARS = 1500;

// format_security_report.py's severities, worst first.
const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] as const;
export type Severity = (typeof SEVERITIES)[number];
export type SeverityCounts = Readonly<Record<Severity, number>>;

// The parts of the message format_security_report.py summarises.
const SUMMARY_PARTS = [
  "trivy",
  "scout",
  "python-audit",
  "cargo-audit",
  "dependabot-alerts",
] as const;
export type SummaryPart = (typeof SUMMARY_PARTS)[number];

/** One scanner's report, as one of its part's lines: a Trivy tag, or pip-audit on uv.lock. */
export interface Source {
  readonly part: SummaryPart;
  readonly name: string;
  readonly scope: string;
  readonly complete: boolean;
  /** Why the source has no full result; empty when it has one. */
  readonly note: string;
  readonly counts: SeverityCounts;
}

/** One advisory, merged across every source that reported it. */
export interface Finding {
  readonly id: string;
  readonly severity: Severity;
  readonly score: number | null;
  readonly title: string;
  readonly url: string;
  readonly remediation: string;
  readonly packages: readonly string[];
  readonly sources: readonly string[];
}

/** What `format_security_report.py --json` writes. */
export interface ScanSummary {
  readonly sources: readonly Source[];
  /** Every merged finding, worst first. */
  readonly findings: readonly Finding[];
  /** How many crates cargo audit warns about: unmaintained or yanked. */
  readonly cargoWarnings: number;
  /** How many open Dependabot alerts a waiver answers. */
  readonly dependabotWaived: number;
}

interface WaiverBase {
  readonly id: string;
  readonly where: string;
  /** Why it is waived: its `.trivyignore.yaml` statement, or its `.cargo/audit.toml` comment. */
  readonly reason: string;
}

/**
 * A waiver the waiver check accepts: it has a reason and an expiry date that has not passed,
 * and no problem the check reports is about it.
 */
export interface AcceptedWaiver extends WaiverBase {
  readonly accepted: true;
  readonly expires: string;
}

/** A waiver with a problem, which the report's `errors` describe. */
export interface UnacceptedWaiver extends WaiverBase {
  readonly accepted: false;
  readonly expires: string | null;
}

export type Waiver = AcceptedWaiver | UnacceptedWaiver;

export interface ExpiringWaiver {
  readonly id: string;
  readonly where: string;
  readonly expires: string;
  readonly days: number;
}

/** What `check_waiver_parity.py --json` writes. */
export interface WaiverReport {
  /** Every waiver in `.trivyignore.yaml` and `.cargo/audit.toml`, broken ones included. */
  readonly waivers: readonly Waiver[];
  /** Expired, undated, unexplained or unmatched waivers: the waiver files do not agree. */
  readonly errors: readonly string[];
  readonly expiring: readonly ExpiringWaiver[];
  readonly warnDays: number;
}

const DENY_CHECKS = ["advisories", "bans", "licenses", "sources"] as const;
type DenyCheck = (typeof DENY_CHECKS)[number];

/** The `fields` of cargo deny's summary line, as far as the message reads them. */
export type CargoDenySummary = Readonly<
  Record<DenyCheck, { readonly errors: number; readonly warnings: number }>
>;

// A rule's security severity when it has one, else its plain severity; worst first.
const CODE_SCANNING_SEVERITIES = [
  "critical",
  "high",
  "error",
  "medium",
  "warning",
  "low",
  "note",
] as const;
type CodeScanningSeverity = (typeof CODE_SCANNING_SEVERITIES)[number];

export interface CodeScanningAlert {
  readonly tool: string;
  readonly severity: CodeScanningSeverity | null;
  readonly rule: string;
  readonly url: string;
}

const VALIDITIES = ["active", "unknown", "inactive"] as const;

/** An open alert, without its link: the message links the list of them on GitHub. */
export interface SecretScanningAlert {
  readonly type: string;
  readonly validity: (typeof VALIDITIES)[number];
}

const ZIZMOR_SEVERITIES = ["High", "Medium", "Low", "Informational", "Unknown"] as const;
const ZIZMOR_CONFIDENCES = ["High", "Medium", "Low", "Unknown"] as const;

export interface ZizmorFinding {
  readonly audit: string;
  readonly severity: (typeof ZIZMOR_SEVERITIES)[number];
  readonly confidence: (typeof ZIZMOR_CONFIDENCES)[number];
  readonly url: string;
}

export type Report<T> =
  | { readonly state: "missing" }
  | { readonly state: "unreadable"; readonly reason: string }
  | { readonly state: "read"; readonly value: T };

/** A job's result, and the report it left. */
export interface JobReport<T> {
  readonly result: JobResult;
  readonly report: Report<T>;
}

export interface ScanRun {
  readonly context: RunContext;
  /** The summary of Trivy, Docker Scout, the Python audit, cargo audit and Dependabot alerts. */
  readonly summary: Report<ScanSummary>;
  /** The result of each job whose report the summary reads. */
  readonly jobs: {
    readonly resolveTags: JobResult;
    readonly trivy: JobResult;
    readonly scout: JobResult;
    readonly pythonAudit: JobResult;
    readonly cargoAudit: JobResult;
    readonly dependabotAlerts: JobResult;
  };
  readonly cargoDeny: JobReport<CargoDenySummary>;
  /** Open Dependabot pull requests, and the oldest one's age; null when not counted. */
  readonly dependabot: { readonly open: number | null; readonly oldestDays: number | null };
  readonly gitleaks: { readonly result: JobResult; readonly findings: number | null };
  readonly trufflehog: {
    readonly result: JobResult;
    /** How many secrets the scan verified; null when it did not count them. */
    readonly verified: number | null;
    /** How the post of where they are ended; null when the job did not get that far. */
    readonly locationsPost: JobResult | null;
  };
  readonly secretScanning: JobReport<readonly SecretScanningAlert[]>;
  readonly codeScanning: JobReport<readonly CodeScanningAlert[]>;
  readonly zizmor: JobReport<readonly ZizmorFinding[]>;
  readonly waivers: Report<WaiverReport>;
}

// ---------------------------------------------------------------------------
// Reading the reports

type Json = Readonly<Record<string, unknown>>;

function object(value: unknown, what: string): Json {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new InputError(`${what} is not a JSON object.`);
  }
  return value as Json;
}

function list(value: Json, key: string, what: string): readonly unknown[] {
  const item = value[key];
  if (!Array.isArray(item)) {
    throw new InputError(`${what} has no list ${key}.`);
  }
  return item;
}

function string(value: Json, key: string, what: string): string {
  const item = value[key];
  if (typeof item !== "string") {
    throw new InputError(`${what} has no text ${key}.`);
  }
  return item;
}

function stringOrNull(value: Json, key: string, what: string): string | null {
  return value[key] === null ? null : string(value, key, what);
}

function strings(value: Json, key: string, what: string): string[] {
  const items = list(value, key, what);
  if (!items.every((item) => typeof item === "string")) {
    throw new InputError(`${what} has a ${key} that is not all text.`);
  }
  return items as string[];
}

function count(value: Json, key: string, what: string): number {
  const item = value[key];
  if (typeof item !== "number" || !Number.isInteger(item) || item < 0) {
    throw new InputError(`${what} has no count ${key}.`);
  }
  return item;
}

function flag(value: Json, key: string, what: string): boolean {
  const item = value[key];
  if (typeof item !== "boolean") {
    throw new InputError(`${what} has no true or false ${key}.`);
  }
  return item;
}

/** One of `known`; the error names what it expects, never what the file holds. */
function oneOf<T extends string>(value: Json, key: string, what: string, known: readonly T[]): T {
  const item = value[key];
  const found = known.find((candidate) => candidate === item);
  if (found === undefined) {
    throw new InputError(`${what} has no ${key} of ${known.join(", ")}.`);
  }
  return found;
}

function parseSource(value: unknown, index: number): Source {
  const what = `sources[${index}]`;
  const item = object(value, what);
  const where = `${what}.counts`;
  const counts = object(item["counts"], where);
  return {
    part: oneOf(item, "part", what, SUMMARY_PARTS),
    name: string(item, "name", what),
    scope: string(item, "scope", what),
    complete: flag(item, "complete", what),
    note: string(item, "note", what),
    counts: {
      CRITICAL: count(counts, "CRITICAL", where),
      HIGH: count(counts, "HIGH", where),
      MEDIUM: count(counts, "MEDIUM", where),
      LOW: count(counts, "LOW", where),
      UNKNOWN: count(counts, "UNKNOWN", where),
    },
  };
}

function parseFinding(value: unknown, index: number): Finding {
  const what = `findings[${index}]`;
  const item = object(value, what);
  const score = item["score"];
  if (score !== null && (typeof score !== "number" || !Number.isFinite(score))) {
    throw new InputError(`${what} has a score that is neither a number nor null.`);
  }
  return {
    id: string(item, "id", what),
    severity: oneOf(item, "severity", what, SEVERITIES),
    score,
    title: string(item, "title", what),
    url: string(item, "url", what),
    remediation: string(item, "remediation", what),
    packages: strings(item, "packages", what),
    sources: strings(item, "sources", what),
  };
}

/** The summary `format_security_report.py --json` writes; an InputError says what does not fit. */
function parseScanSummary(value: unknown): ScanSummary {
  const what = "The scan summary";
  const summary = object(value, what);
  return {
    sources: list(summary, "sources", what).map(parseSource),
    findings: list(summary, "findings", what).map(parseFinding),
    cargoWarnings: count(summary, "cargo_warnings", what),
    dependabotWaived: count(summary, "dependabot_waived", what),
  };
}

/** One of the report's waivers; an accepted one must have an expiry date and a reason. */
function parseWaiver(value: unknown, index: number): Waiver {
  const what = `waivers[${index}]`;
  const item = object(value, what);
  const base = {
    id: string(item, "id", what),
    where: string(item, "where", what),
    reason: string(item, "reason", what),
  };
  const expires = stringOrNull(item, "expires", what);
  if (!flag(item, "accepted", what)) {
    return { ...base, accepted: false, expires };
  }
  if (expires === null || base.reason.trim() === "") {
    throw new InputError(`${what} is accepted without an expiry date and a reason.`);
  }
  return { ...base, accepted: true, expires };
}

/** The report `check_waiver_parity.py --json` writes. */
function parseWaiverReport(value: unknown): WaiverReport {
  const what = "The waiver report";
  const report = object(value, what);
  return {
    waivers: list(report, "waivers", what).map(parseWaiver),
    errors: strings(report, "errors", what),
    expiring: list(report, "expiring", what).map((entry, index) => {
      const where = `expiring[${index}]`;
      const item = object(entry, where);
      return {
        id: string(item, "id", where),
        where: string(item, "where", where),
        expires: string(item, "expires", where),
        days: count(item, "days", where),
      };
    }),
    warnDays: count(report, "warn_days", what),
  };
}

/** The `fields` of the `{"type":"summary"}` line `cargo deny --format json check` writes. */
function parseCargoDeny(value: unknown): CargoDenySummary {
  const what = "The cargo deny summary";
  const summary = object(value, what);
  const check = (name: DenyCheck) => {
    const counts = object(summary[name], `${what}'s ${name}`);
    return {
      errors: count(counts, "errors", `${what}'s ${name}`),
      warnings: count(counts, "warnings", `${what}'s ${name}`),
    };
  };
  return {
    advisories: check("advisories"),
    bans: check("bans"),
    licenses: check("licenses"),
    sources: check("sources"),
  };
}

/** The open code scanning alerts on the default branch. */
function parseCodeScanning(value: unknown): readonly CodeScanningAlert[] {
  const what = "The code scanning report";
  return list(object(value, what), "alerts", what).map((entry, index) => {
    const where = `alerts[${index}]`;
    const item = object(entry, where);
    // GitHub gives a rule with no severity as null or as "none".
    const unrated = item["severity"] === null || item["severity"] === "none";
    return {
      tool: string(item, "tool", where),
      severity: unrated ? null : oneOf(item, "severity", where, CODE_SCANNING_SEVERITIES),
      rule: string(item, "rule", where),
      url: string(item, "url", where),
    };
  });
}

/** The open secret scanning alerts, fetched without the secrets; each one's link is not read. */
function parseSecretScanning(value: unknown): readonly SecretScanningAlert[] {
  const what = "The secret scanning report";
  return list(object(value, what), "alerts", what).map((entry, index) => {
    const where = `alerts[${index}]`;
    const item = object(entry, where);
    return {
      type: string(item, "type", where),
      validity: oneOf(item, "validity", where, VALIDITIES),
    };
  });
}

/** zizmor's findings, reduced to what the message shows. */
function parseZizmor(value: unknown): readonly ZizmorFinding[] {
  const what = "The zizmor report";
  return list(object(value, what), "findings", what).map((entry, index) => {
    const where = `findings[${index}]`;
    const item = object(entry, where);
    return {
      audit: string(item, "audit", where),
      severity: oneOf(item, "severity", where, ZIZMOR_SEVERITIES),
      confidence: oneOf(item, "confidence", where, ZIZMOR_CONFIDENCES),
      url: string(item, "url", where),
    };
  });
}

function errorCode(error: unknown): string | null {
  return typeof error === "object" && error !== null && "code" in error
    ? String(error.code)
    : null;
}

/** The report at `path`: missing when nothing wrote it, unreadable when it does not parse. */
async function readReport<T>(path: string, parse: (value: unknown) => T): Promise<Report<T>> {
  let raw: string;
  try {
    raw = await readFile(path, "utf8");
  } catch (error) {
    const code = errorCode(error);
    if (code === "ENOENT") {
      return { state: "missing" };
    }
    if (code !== null) {
      return { state: "unreadable", reason: `it could not be opened (${code})` };
    }
    throw error;
  }
  try {
    return { state: "read", value: parse(JSON.parse(raw)) };
  } catch (error) {
    if (error instanceof SyntaxError) {
      return { state: "unreadable", reason: "it is not JSON" };
    }
    if (error instanceof InputError) {
      return { state: "unreadable", reason: error.message };
    }
    throw error;
  }
}

/** A step of the notify job that writes a report this script reads. */
interface Step {
  /** The step, as a sentence's subject: "the waiver check". */
  readonly what: string;
  readonly outcome: JobResult;
}

/** The report at `path`; unreadable, and not read, when a step that writes it did not succeed. */
async function readAfter<T>(
  steps: readonly Step[],
  path: string,
  parse: (value: unknown) => T,
): Promise<Report<T>> {
  const failed = steps.find((step) => step.outcome !== "success");
  if (failed !== undefined) {
    return { state: "unreadable", reason: `${failed.what} ${ended(failed.outcome)}` };
  }
  return readReport(path, parse);
}

// ---------------------------------------------------------------------------
// The parts

type PartLevel = "alert" | "failed" | "notice" | "open" | "clean";

const PART_EMOJI: Readonly<Record<PartLevel, string>> = {
  alert: ":rotating_light:",
  failed: ":x:",
  notice: ":information_source:",
  open: ":inbox_tray:",
  clean: ":white_check_mark:",
};

/** One part of the scan: its field, and the phrases it adds to the alert or the notice. */
interface Part {
  readonly name: string;
  /** What it scanned, when its lines do not say. */
  readonly scanned: string;
  readonly level: PartLevel;
  readonly lines: readonly string[];
  readonly alerts: readonly string[];
  readonly notices: readonly string[];
}

/**
 * A part's level: what it found that alerts, then a missing result, then a notice. A
 * missing result is its own level so that its field says :x:, as the baseline does.
 */
function levelOf(state: { found: boolean; problem: string | null; noticed: boolean }): PartLevel {
  if (state.found) {
    return "alert";
  }
  if (state.problem !== null) {
    return "failed";
  }
  return state.noticed ? "notice" : "clean";
}

const isSevere = (value: Severity) => value === "CRITICAL" || value === "HIGH";

/** Text that ends a sentence, so the next one can follow it. */
function sentence(text: string): string {
  return /[.!?…]$/.test(text) ? text : `${text}.`;
}

/** `label` linked to `raw` when that is a plain https URL; otherwise `label` alone. */
function linked(raw: string, label: string): string {
  const url = parseHttps(raw);
  if (url === null || url.username !== "" || url.password !== "" || label === "") {
    return label;
  }
  // Inside a link, `&` is still an entity; `|` would end the URL and `@here` would ping.
  const href = url.href.replaceAll("&", "&amp;").replaceAll("|", "%7C").replaceAll("@", "%40");
  return href.length > MAX_URL_CHARS ? label : `<${href}|${label}>`;
}

/**
 * At most `maxLines` of `lines` that fit in a field, then how many were left out: as
 * fitLines does for a section's 3000 characters, for a field's 2000.
 */
function fitField(lines: readonly string[], maxLines: number): string {
  const kept: string[] = [];
  let length = 0;
  for (const line of lines.slice(0, maxLines)) {
    if (length + line.length + 1 > FIELD_LIST_CHARS) {
      break;
    }
    kept.push(line);
    length += line.length + 1;
  }
  const left = lines.length - kept.length;
  return left > 0 ? [...kept, `…and ${left} more.`].join("\n") : kept.join("\n");
}

/** "1 critical, 2 high", or "clean". */
function countsText(counts: SeverityCounts): string {
  const found = SEVERITIES.filter((severity) => counts[severity] > 0).map(
    (severity) => `${counts[severity]} ${severity.toLowerCase()}`,
  );
  return found.length === 0 ? "clean" : found.join(", ");
}

function unreadableLine(reason: string): string {
  return `The report could not be read: ${sentence(escapeMrkdwn(reason, 200))}`;
}

function sourceLine(source: Source, label: string): string {
  const note = source.note.trim() === "" ? "" : ` (${escapeMrkdwn(source.note, 120)})`;
  const found = countsText(source.counts);
  if (source.complete) {
    return `${label}: ${found}${note}`;
  }
  const incomplete = found === "clean" ? "incomplete" : `${found}, incomplete`;
  return `${label}: ${incomplete}${note}`;
}

interface SummaryPartSpec {
  readonly part: SummaryPart;
  readonly name: string;
  /** What it scanned, when its sources' lines do not say. */
  readonly scanned: string;
  /** Each job whose report the summary reads for the part: its name, and its result. */
  readonly jobs: readonly (readonly [string, JobResult])[];
  /** What a source scanned, as its line starts: a tag, or a scanner and its lockfile. */
  readonly label: (source: Source) => string;
  readonly maxLines: number;
}

/** What the summary and the jobs it reads say of one part. */
interface SummaryView {
  readonly lines: readonly string[];
  /** Why the part has no full result, as a phrase of the alert; null when it has one. */
  readonly problem: string | null;
  /** Whether a source counted a CRITICAL or HIGH. */
  readonly severe: boolean;
  /** Whether a source counted anything below HIGH. */
  readonly below: boolean;
}

function summaryView(summary: Report<ScanSummary>, spec: SummaryPartSpec): SummaryView {
  const lines: string[] = [];
  const failedJobs = spec.jobs.filter(([, result]) => result !== "success");
  const [firstFailed] = failedJobs;
  let problem =
    firstFailed === undefined ? null : `a ${firstFailed[0]} job that ${ended(firstFailed[1])}`;
  let severe = false;
  let below = false;
  if (summary.state === "read") {
    const sources = summary.value.sources.filter((source) => source.part === spec.part);
    if (sources.length === 0) {
      lines.push("No result: the summary has none for it.");
      problem ??= `no ${spec.name} result in the summary`;
    } else {
      const sourceLines = sources.map((source) => sourceLine(source, spec.label(source)));
      lines.push(fitField(sourceLines, spec.maxLines));
    }
    for (const source of sources) {
      severe ||= source.counts.CRITICAL + source.counts.HIGH > 0;
      below ||= source.counts.MEDIUM + source.counts.LOW + source.counts.UNKNOWN > 0;
      if (!source.complete) {
        problem ??= `an incomplete ${spec.name} scan`;
      }
    }
  }
  for (const [job, result] of failedJobs) {
    lines.push(`The ${job} job ${ended(result)}.`);
  }
  if (summary.state === "missing") {
    lines.push("No report: the summary was not written. The run's log says why.");
    problem ??= `a ${spec.name} scan that left no report`;
  } else if (summary.state === "unreadable") {
    lines.push(unreadableLine(summary.reason));
    problem ??= `a ${spec.name} report that could not be read`;
  }
  return { lines, problem, severe, below };
}

/** A part the summary reports, with what else the part adds. */
function summaryPart(
  summary: Report<ScanSummary>,
  spec: SummaryPartSpec,
  extra: { readonly lines: readonly string[]; readonly notices: readonly string[] },
): Part {
  const view = summaryView(summary, spec);
  return {
    name: spec.name,
    scanned: spec.scanned,
    level: levelOf({
      found: view.severe,
      problem: view.problem,
      noticed: view.below || extra.notices.length > 0,
    }),
    lines: [...view.lines, ...extra.lines],
    alerts: view.problem === null ? [] : [view.problem],
    notices: extra.notices,
  };
}

const NO_EXTRA = { lines: [], notices: [] } as const;

function trivyPart(run: ScanRun): Part {
  return summaryPart(
    run.summary,
    {
      part: "trivy",
      name: "Trivy",
      scanned: "published tags",
      jobs: [
        ["resolve-tags", run.jobs.resolveTags],
        ["Trivy", run.jobs.trivy],
      ],
      label: (source) => codeSpan(source.scope, 60),
      maxLines: MAX_TAG_LINES,
    },
    NO_EXTRA,
  );
}

function scoutPart(run: ScanRun): Part {
  return summaryPart(
    run.summary,
    {
      part: "scout",
      name: "Docker Scout",
      scanned: "",
      jobs: [["Docker Scout", run.jobs.scout]],
      label: (source) => codeSpan(source.scope, 60),
      maxLines: MAX_FIELD_LINES,
    },
    NO_EXTRA,
  );
}

function pythonAuditPart(run: ScanRun): Part {
  return summaryPart(
    run.summary,
    {
      part: "python-audit",
      name: "Python audit",
      scanned: "",
      jobs: [["Python audit", run.jobs.pythonAudit]],
      // A code span keeps a path as written: `test_offline_mode/requirements.txt`.
      label: (source) => `${escapeMrkdwn(source.name, 40)} on ${codeSpan(source.scope, 60)}`,
      maxLines: MAX_FIELD_LINES,
    },
    NO_EXTRA,
  );
}

function cargoAuditPart(run: ScanRun): Part {
  const warnings = run.summary.state === "read" ? run.summary.value.cargoWarnings : 0;
  return summaryPart(
    run.summary,
    {
      part: "cargo-audit",
      name: "cargo audit",
      scanned: "",
      jobs: [["cargo audit", run.jobs.cargoAudit]],
      label: (source) => escapeMrkdwn(source.scope, 60),
      maxLines: MAX_FIELD_LINES,
    },
    warnings === 0
      ? NO_EXTRA
      : {
          lines: [`${plural(warnings, "warning", "warnings")}: unmaintained or yanked crates.`],
          notices: [plural(warnings, "cargo audit warning", "cargo audit warnings")],
        },
  );
}

function dependabotAlertsPart(run: ScanRun): Part {
  const waived = run.summary.state === "read" ? run.summary.value.dependabotWaived : 0;
  return summaryPart(
    run.summary,
    {
      part: "dependabot-alerts",
      name: "Dependabot alerts",
      scanned: "",
      jobs: [["Dependabot alerts", run.jobs.dependabotAlerts]],
      label: (source) => escapeMrkdwn(source.scope, 60),
      maxLines: MAX_FIELD_LINES,
    },
    waived === 0
      ? NO_EXTRA
      : {
          lines: [`${plural(waived, "alert", "alerts")} waived.`],
          notices: [plural(waived, "waived Dependabot alert", "waived Dependabot alerts")],
        },
  );
}

/** What a job and its report say of a part, and the report when it was read. */
interface ReportView<T> {
  /** Why there is no report, or how the job ended after writing it. */
  readonly lines: readonly string[];
  readonly problem: string | null;
  readonly value: T | null;
}

function reportView<T>(name: string, job: JobReport<T>): ReportView<T> {
  const { result, report } = job;
  const jobProblem = result === "success" ? null : `a ${name} job that ${ended(result)}`;
  if (report.state === "missing") {
    const left = result === "success" ? "the job passed but left none" : `the job ${ended(result)}`;
    return {
      lines: [`No report: ${left}. The run's log says why.`],
      problem: jobProblem ?? `a ${name} scan that left no report`,
      value: null,
    };
  }
  if (report.state === "unreadable") {
    return {
      lines: [
        ...(result === "success" ? [] : [`The job ${ended(result)}.`]),
        unreadableLine(report.reason),
      ],
      problem: jobProblem ?? `a ${name} report that could not be read`,
      value: null,
    };
  }
  return {
    lines:
      result === "success"
        ? []
        : [`The job ${ended(result)} after writing its report; the run's log says why.`],
    problem: jobProblem,
    value: report.value,
  };
}

/** A part read from its own report: what the report found, then why it is not complete. */
function reportPart<T>(
  spec: { readonly name: string; readonly scanned: string; readonly job: JobReport<T> },
  found: (value: T) => {
    readonly lines: readonly string[];
    readonly alerts: readonly string[];
    readonly notices: readonly string[];
  },
): Part {
  const view = reportView(spec.name, spec.job);
  const result = view.value === null ? { lines: [], alerts: [], notices: [] } : found(view.value);
  return {
    name: spec.name,
    scanned: spec.scanned,
    level: levelOf({
      found: result.alerts.length > 0,
      problem: view.problem,
      noticed: result.notices.length > 0,
    }),
    lines: [...result.lines, ...view.lines],
    alerts: view.problem === null ? result.alerts : [...result.alerts, view.problem],
    notices: result.notices,
  };
}

function cargoDenyPart(run: ScanRun): Part {
  return reportPart(
    { name: "cargo deny", scanned: "Cargo.lock", job: run.cargoDeny },
    (summary) => {
      let errors = 0;
      let warnings = 0;
      const lines: string[] = [];
      for (const check of DENY_CHECKS) {
        const counts = summary[check];
        errors += counts.errors;
        warnings += counts.warnings;
        const found = [
          ...(counts.errors > 0 ? [plural(counts.errors, "error", "errors")] : []),
          ...(counts.warnings > 0 ? [plural(counts.warnings, "warning", "warnings")] : []),
        ];
        if (found.length > 0) {
          lines.push(`${check}: ${found.join(", ")}`);
        }
      }
      return {
        lines: lines.length === 0 ? ["clean"] : lines,
        alerts: errors > 0 ? [plural(errors, "cargo deny error", "cargo deny errors")] : [],
        notices:
          warnings > 0 ? [plural(warnings, "cargo deny warning", "cargo deny warnings")] : [],
      };
    },
  );
}

function dependabotQueuePart(run: ScanRun): Part {
  const { open, oldestDays } = run.dependabot;
  const part = { name: "Dependabot pull requests", scanned: "", notices: [] };
  if (open === null) {
    const problem = "a Dependabot queue that was not counted";
    return {
      ...part,
      level: "failed",
      lines: ["Not counted: dependabot-queue.sh failed. The run's log says why."],
      alerts: [problem],
    };
  }
  if (open === 0) {
    return { ...part, level: "clean", lines: ["No open pull request."], alerts: [] };
  }
  let age = "";
  if (oldestDays === 0) {
    age = ", the oldest less than a day old";
  } else if (oldestDays !== null) {
    age = `, the oldest ${plural(oldestDays, "day", "days")} old`;
  }
  const line = `${plural(open, "open pull request", "open pull requests")}${age}.`;
  if (oldestDays !== null && oldestDays > DEPENDABOT_OVERDUE_DAYS) {
    const overdue = `a Dependabot pull request open for ${plural(oldestDays, "day", "days")}`;
    return { ...part, level: "alert", lines: [line], alerts: [overdue] };
  }
  return { ...part, level: "open", lines: [line], alerts: [] };
}

/** What happened to a history scan that gave no usable count, by its job's result. */
const NOT_SCANNED: Readonly<Record<JobResult, string>> = {
  success: "The job passed but gave no count, so its result is unknown.",
  failure: "Did not complete, so the history was not fully scanned.",
  cancelled: "Cancelled, so the history was not fully scanned.",
  skipped: "Did not run, so the history was not scanned.",
};

/**
 * Only the count leaves the gitleaks job, which uploads nothing to code scanning: where each
 * finding is stays with whoever runs gitleaks in a clone, as this repository's logs and
 * artifacts are public.
 */
function gitleaksPart(run: ScanRun): Part {
  const { result, findings: found } = run.gitleaks;
  const part = { name: "gitleaks", scanned: "whole history", notices: [] };
  if (found === null) {
    return {
      ...part,
      level: "failed",
      lines: [`${NOT_SCANNED[result]} The run's log says why.`],
      alerts: ["a gitleaks scan that did not complete"],
    };
  }
  const alerts = found > 0 ? [plural(found, "gitleaks finding", "gitleaks findings")] : [];
  const lines = [
    found === 0
      ? "No finding in the history."
      : `${plural(found, "finding", "findings")} in the history. Run ` +
        "`gitleaks git --redact -v` in a clone to see where.",
  ];
  const problem = result === "success" ? null : `a gitleaks job that ${ended(result)}`;
  if (problem !== null) {
    lines.push(`The job ${ended(result)} after counting; the run's log says why.`);
    alerts.push(problem);
  }
  return { ...part, level: levelOf({ found: found > 0, problem, noticed: false }), lines, alerts };
}

/** Whether TruffleHog's result can be trusted: a count from a scan that finished. */
function trufflehogScanned(trufflehog: ScanRun["trufflehog"]): boolean {
  const { result, verified } = trufflehog;
  return verified !== null && (result === "success" || verified > 0);
}

function trufflehogPart(run: ScanRun): Part {
  const { trufflehog } = run;
  const part = { name: "TruffleHog", scanned: "verified secrets, whole history", notices: [] };
  const verified = trufflehog.verified ?? 0;
  if (verified > 0) {
    const secrets =
      `${plural(verified, "secret", "secrets")} in the history still ` +
      `${verified === 1 ? "works" : "work"}. Revoke each one where it was issued.`;
    const post = trufflehog.locationsPost;
    const where =
      post === "success"
        ? "Where each one is was posted before this message."
        : `:x: Where each one is was not posted: that step ` +
          `${post === null ? "did not run" : ended(post)}. Run ` +
          "`LOCATIONS_FILE=/dev/stdout .github/scripts/trufflehog-verified.sh` in a clone to " +
          "see it.";
    return {
      ...part,
      level: "alert",
      lines: [secrets, where],
      alerts: [plural(verified, "verified secret", "verified secrets")],
    };
  }
  if (trufflehogScanned(trufflehog)) {
    return { ...part, level: "clean", lines: ["No verified secret in the history."], alerts: [] };
  }
  return {
    ...part,
    level: "failed",
    lines: [`${NOT_SCANNED[trufflehog.result]} The run's log says why.`],
    alerts: ["a TruffleHog scan that did not complete"],
  };
}

/** Each type once, in the order the alerts give them: "A, B and C", or "A, …, E and 2 more". */
function secretTypes(alerts: readonly SecretScanningAlert[]): string {
  const types = [...new Set(alerts.map((alert) => alert.type))];
  const named = types.slice(0, MAX_SECRET_TYPES).map((type) => escapeMrkdwn(type, 60));
  const more = types.length - named.length;
  if (more > 0) {
    return `${named.join(", ")} and ${more} more`;
  }
  const last = named.pop() ?? "";
  return named.length === 0 ? last : `${named.join(", ")} and ${last}`;
}

/** How many alerts are open, how many active, and of which types; GitHub lists each one. */
function secretScanningPart(run: ScanRun): Part {
  const alertsUrl = `${run.context.repoUrl}/security/secret-scanning`;
  return reportPart(
    { name: "GitHub secret scanning", scanned: "open alerts", job: run.secretScanning },
    (alerts) => {
      if (alerts.length === 0) {
        return { lines: ["clean"], alerts: [], notices: [] };
      }
      const active = alerts.filter((alert) => alert.validity === "active").length;
      return {
        lines: [
          `${plural(alerts.length, "open alert", "open alerts")}, ` +
            `${active === 0 ? "none" : active} active: ${sentence(secretTypes(alerts))}`,
          `${linked(alertsUrl, "Secret scanning")} lists each one.`,
        ],
        alerts: [
          plural(alerts.length, "open secret scanning alert", "open secret scanning alerts"),
        ],
        notices: [],
      };
    },
  );
}

// The tools that upload their SARIF to code scanning but have a part of their own, which
// reports their findings with the waivers applied: GitHub names them `Trivy` and
// `Docker Scout`, compared here trimmed and in lower case. gitleaks uploads nothing.
const TOOLS_WITH_A_PART = ["trivy", "docker scout"];
const RAISING_CODE_SCANNING: readonly (CodeScanningSeverity | null)[] = [
  "critical",
  "high",
  "error",
];

function codeScanningCounts(alerts: readonly CodeScanningAlert[]): string {
  const counts = CODE_SCANNING_SEVERITIES.map((severity) => {
    const found = alerts.filter((alert) => alert.severity === severity).length;
    if (found === 0) {
      return "";
    }
    if (severity === "error" || severity === "warning" || severity === "note") {
      return plural(found, severity, `${severity}s`);
    }
    return `${found} ${severity}`;
  });
  const unrated = alerts.filter((alert) => alert.severity === null).length;
  counts.push(unrated === 0 ? "" : `${unrated} without a severity`);
  return counts.filter((text) => text !== "").join(", ");
}

function codeScanningPart(run: ScanRun): Part {
  return reportPart(
    {
      name: "GitHub code scanning",
      scanned: "open alerts, default branch",
      job: run.codeScanning,
    },
    (alerts) => {
      if (alerts.length === 0) {
        return { lines: ["clean"], alerts: [], notices: [] };
      }
      const hasPart = (alert: CodeScanningAlert) =>
        TOOLS_WITH_A_PART.includes(alert.tool.trim().toLowerCase());
      const raising = alerts.filter(
        (alert) => !hasPart(alert) && RAISING_CODE_SCANNING.includes(alert.severity),
      );
      const others = alerts.length - raising.length;
      const fromParts = alerts.filter(hasPart).length;
      const lines = [
        `${plural(alerts.length, "open alert", "open alerts")}: ${codeScanningCounts(alerts)}.`,
      ];
      if (fromParts > 0) {
        lines.push(
          `${fromParts} of them from Trivy or Docker Scout, which their own parts report.`,
        );
      }
      if (raising.length > 0) {
        const listed = raising.map(
          (alert) =>
            `• ${linked(alert.url, escapeMrkdwn(alert.rule, 80))} ` +
            `(${escapeMrkdwn(alert.tool, 40)}, ${alert.severity ?? "no severity"})`,
        );
        lines.push(fitField(listed, MAX_FIELD_LINES));
      }
      return {
        lines,
        alerts:
          raising.length > 0
            ? [
                `${plural(raising.length, "code scanning alert", "code scanning alerts")} at ` +
                  "critical, high or error",
              ]
            : [],
        notices:
          others > 0
            ? [plural(others, "other code scanning alert", "other code scanning alerts")]
            : [],
      };
    },
  );
}

function zizmorPart(run: ScanRun): Part {
  return reportPart(
    { name: "zizmor", scanned: "workflows", job: run.zizmor },
    (findings) => {
      if (findings.length === 0) {
        return { lines: ["clean"], alerts: [], notices: [] };
      }
      const counts = ZIZMOR_SEVERITIES.map((severity) => {
        const found = findings.filter((finding) => finding.severity === severity).length;
        return found === 0 ? "" : `${found} ${severity.toLowerCase()}`;
      }).filter((text) => text !== "");
      const high = findings.filter((finding) => finding.severity === "High");
      const below = findings.length - high.length;
      const lines = [`${plural(findings.length, "finding", "findings")}: ${counts.join(", ")}.`];
      if (high.length > 0) {
        const listed = high.map(
          (finding) =>
            `• ${linked(finding.url, escapeMrkdwn(finding.audit, 80))}, confidence ` +
            finding.confidence.toLowerCase(),
        );
        lines.push(fitField(listed, MAX_FIELD_LINES));
      }
      return {
        lines,
        alerts:
          high.length > 0
            ? [plural(high.length, "High zizmor finding", "High zizmor findings")]
            : [],
        notices:
          below > 0 ? [`${plural(below, "zizmor finding", "zizmor findings")} below High`] : [],
      };
    },
  );
}

/** A waiver's id and file, which together tell it from every other. */
function waiverKey(waiver: { readonly id: string; readonly where: string }): string {
  return JSON.stringify([waiver.where, waiver.id]);
}

/**
 * The waivers the waiver check accepts that do not expire soon, in the order it lists them
 * (soonest expiry first). An expiring one is listed with the waivers to fix or renew instead.
 */
function acceptedWaivers(report: WaiverReport): AcceptedWaiver[] {
  const expiring = new Set(report.expiring.map(waiverKey));
  return report.waivers.filter(
    (waiver): waiver is AcceptedWaiver => waiver.accepted && !expiring.has(waiverKey(waiver)),
  );
}

function waiversPart(run: ScanRun): Part {
  const report = run.waivers;
  const part = { name: "Waiver check", scanned: "" };
  if (report.state === "missing") {
    return {
      ...part,
      level: "failed",
      lines: ["No report: the waiver check wrote none. The run's log says why."],
      alerts: ["a waiver check that left no report"],
      notices: [],
    };
  }
  if (report.state === "unreadable") {
    return {
      ...part,
      level: "failed",
      lines: [unreadableLine(report.reason)],
      alerts: ["a waiver report that could not be read"],
      notices: [],
    };
  }
  const { waivers, errors, expiring, warnDays } = report.value;
  const accepted = acceptedWaivers(report.value).length;
  const within = `within ${plural(warnDays, "day", "days")}`;
  let first = "No waiver";
  if (accepted > 0) {
    const soon = expiring.length === 0 ? "" : `, ${expiring.length} expiring ${within}`;
    first = `${plural(accepted, "waiver", "waivers")} accepted${soon}`;
  } else if (expiring.length > 0) {
    first = `${plural(expiring.length, "waiver", "waivers")} expiring ${within}`;
  } else if (waivers.length > 0) {
    first = "No waiver accepted";
  }
  const lines = [`${first}.`];
  if (errors.length > 0) {
    lines.push(`${plural(errors.length, "problem", "problems")}, listed below.`);
  }
  const notices = [
    ...(accepted > 0 ? [plural(accepted, "accepted waiver", "accepted waivers")] : []),
    ...(expiring.length > 0
      ? [`${plural(expiring.length, "waiver", "waivers")} expiring ${within}`]
      : []),
  ];
  return {
    ...part,
    level: levelOf({ found: errors.length > 0, problem: null, noticed: notices.length > 0 }),
    lines,
    alerts: errors.length > 0 ? [plural(errors.length, "waiver problem", "waiver problems")] : [],
    notices,
  };
}

/** The message's groups of parts, in the order it shows them. */
function partGroups(
  run: ScanRun,
): readonly { readonly title: string; readonly parts: readonly Part[] }[] {
  return [
    { title: "Images", parts: [trivyPart(run), scoutPart(run)] },
    {
      title: "Dependencies",
      parts: [
        pythonAuditPart(run),
        cargoAuditPart(run),
        cargoDenyPart(run),
        dependabotAlertsPart(run),
        dependabotQueuePart(run),
      ],
    },
    { title: "Secrets", parts: [gitleaksPart(run), trufflehogPart(run), secretScanningPart(run)] },
    { title: "Code and workflows", parts: [codeScanningPart(run), zizmorPart(run)] },
    { title: "Waivers", parts: [waiversPart(run)] },
  ];
}

// ---------------------------------------------------------------------------
// What the run found

/**
 * Whether any scan produced a result: a complete source in the summary, a report of cargo
 * deny, code scanning, secret scanning or zizmor, gitleaks' count or TruffleHog's. When
 * none did, the message says the run failed.
 */
export function anyScanned(run: ScanRun): boolean {
  return (
    (run.summary.state === "read" && run.summary.value.sources.some((source) => source.complete)) ||
    run.cargoDeny.report.state === "read" ||
    run.secretScanning.report.state === "read" ||
    run.codeScanning.report.state === "read" ||
    run.zizmor.report.state === "read" ||
    run.gitleaks.findings !== null ||
    trufflehogScanned(run.trufflehog)
  );
}

function assessParts(
  summary: Report<ScanSummary>,
  parts: readonly Part[],
): { alerts: string[]; notices: string[] } {
  const alerts: string[] = [];
  const notices: string[] = [];
  if (summary.state === "read") {
    const { findings } = summary.value;
    const severe = findings.filter((finding) => isSevere(finding.severity)).length;
    if (severe > 0) {
      alerts.push(plural(severe, "HIGH/CRITICAL finding", "HIGH/CRITICAL findings"));
    }
    if (findings.length > severe) {
      notices.push(`${plural(findings.length - severe, "finding", "findings")} below HIGH`);
    }
  }
  for (const part of parts) {
    alerts.push(...part.alerts);
    notices.push(...part.notices);
  }
  return { alerts, notices };
}

/**
 * What the run found: the phrases that make it an alert, and those that make a notice.
 * Every part that failed, was cancelled or did not run is an alert.
 */
export function assess(run: ScanRun): { alerts: string[]; notices: string[] } {
  return assessParts(
    run.summary,
    partGroups(run).flatMap((group) => group.parts),
  );
}

// ---------------------------------------------------------------------------
// The scan's message

function partField(part: Part): string {
  const scanned = part.scanned === "" ? "" : ` · ${part.scanned}`;
  return `${PART_EMOJI[part.level]} *${part.name}*${scanned}\n${part.lines.join("\n")}`;
}

const worstFirst = (a: Finding, b: Finding) =>
  SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
  (b.score ?? -1) - (a.score ?? -1);

/** `• *HIGH 7.5* <url|CVE-…> `pkg@ver` — title. remediation _(Trivy latest)_` */
function findingLine(finding: Finding): string {
  const score = finding.score === null ? "" : ` ${finding.score.toFixed(1)}`;
  const parts = [
    `• *${finding.severity}${score}*`,
    linked(finding.url, escapeMrkdwn(finding.id, 60)),
  ];
  if (finding.packages.length > 0) {
    const more = finding.packages.length > 3 ? ` +${finding.packages.length - 3} more` : "";
    parts.push(`${codeSpan(finding.packages.slice(0, 3).join(", "), 120)}${more}`);
  }
  const detail = [escapeMrkdwn(finding.title, 120), escapeMrkdwn(finding.remediation, 160)]
    .filter((text) => text !== "")
    .map(sentence);
  if (detail.length > 0) {
    parts.push(`— ${detail.join(" ")}`);
  }
  if (finding.sources.length > 0) {
    const sources = finding.sources.slice(0, 4).map((source) => escapeMrkdwn(source, 40));
    const more = finding.sources.length > 4 ? `, +${finding.sources.length - 4} more` : "";
    parts.push(`_(${sources.join(", ")}${more})_`);
  }
  return parts.join(" ");
}

function findingsSections(summary: Report<ScanSummary>, runUrl: string): Block[] {
  if (summary.state !== "read" || summary.value.findings.length === 0) {
    return [];
  }
  const findings = [...summary.value.findings].sort(worstFirst);
  const every =
    findings.length > MAX_FINDING_LINES ? ` (see <${runUrl}|the run> for every one)` : "";
  const title = `*${plural(findings.length, "finding", "findings")}*, worst first${every}`;
  return [section(`${title}\n${fitLines(findings.map(findingLine), MAX_FINDING_LINES)}`)];
}

/** One line per accepted waiver: the id, the date it ends, the file it is in, and why. */
function acceptedWaiverLines(report: WaiverReport): string[] {
  return acceptedWaivers(report).map(
    (waiver) =>
      `• ${codeSpan(waiver.id, 60)} until ${escapeMrkdwn(waiver.expires, 30)}, ` +
      `in ${codeSpan(waiver.where, 80)} — ${escapeMrkdwn(waiver.reason, 160)}`,
  );
}

function waiverSections(report: Report<WaiverReport>): Block[] {
  if (report.state !== "read") {
    return [];
  }
  const { errors, expiring } = report.value;
  const lines = [
    ...errors.map((error) => `:x: ${escapeMrkdwn(error, 300)}`),
    ...expiring.map((waiver) => {
      const when = waiver.days === 0 ? "today" : `in ${plural(waiver.days, "day", "days")}`;
      return (
        `• ${codeSpan(waiver.id, 60)} in ${codeSpan(waiver.where, 80)} expires ` +
        `${escapeMrkdwn(waiver.expires, 30)}, ${when}`
      );
    }),
  ];
  const blocks: Block[] = [];
  if (lines.length > 0) {
    blocks.push(section(`*Waivers to fix or renew*\n${fitLines(lines, MAX_WAIVER_LINES)}`));
  }
  const accepted = acceptedWaiverLines(report.value);
  if (accepted.length > 0) {
    blocks.push(section(`*Accepted waivers*\n${fitLines(accepted, MAX_WAIVER_LINES)}`));
  }
  return blocks;
}

export type Level = "alert" | "notice";

/**
 * The scan's message: an alert, a notice, or null when the scan found nothing to report.
 * The alert opens with a header, :rotating_light: and "Security alert"; the notice with a
 * line, :information_source: and "Security notice". When no scan produced a result, the
 * alert's header says the scan failed.
 */
export function buildScanMessage(
  run: ScanRun,
): { readonly level: Level; readonly payload: SlackPayload } | null {
  const groups = partGroups(run);
  const { alerts, notices } = assessParts(
    run.summary,
    groups.flatMap((group) => group.parts),
  );
  if (alerts.length === 0 && notices.length === 0) {
    return null;
  }
  const isAlert = alerts.length > 0;
  const summary = [...alerts, ...notices].join("; ");
  const { context } = run;
  const scanned = `${context.repo} (${context.branch})`;
  const scannedMrkdwn = `${escapeMrkdwn(context.repo)} (${escapeMrkdwn(context.branch)})`;
  let opening: Block[];
  let text: string;
  if (!anyScanned(run)) {
    opening = [
      header(`:rotating_light: Security alert: the security scan of ${scanned} failed`),
      section(
        `*<${context.runUrl}|The run> failed: no scan produced a result*, so this run says ` +
          `nothing about the images, the dependencies, the secrets or the code: ${summary}.`,
      ),
    ];
    text =
      `:rotating_light: Security alert: the security scan of ${scannedMrkdwn} failed: ` +
      `${summary}.`;
  } else if (isAlert) {
    opening = [
      header(`:rotating_light: Security alert: ${scanned}`),
      section(`*Security scan*: ${summary}.`),
    ];
    text = `:rotating_light: Security alert: the security scan of ${scannedMrkdwn}: ${summary}.`;
  } else {
    opening = [
      section(
        `:information_source: *Security notice: the security scan of ${scannedMrkdwn}*: ` +
          `${summary}.`,
      ),
    ];
    text =
      `:information_source: Security notice: the security scan of ${scannedMrkdwn}: ` +
      `${summary}.`;
  }
  const blocks: Block[] = [
    ...opening,
    ...groups.flatMap((group): Block[] => [
      section(`*${group.title}*`),
      {
        type: "section",
        fields: group.parts.map((part) => ({ type: "mrkdwn", text: partField(part) })),
      },
    ]),
    ...findingsSections(run.summary, context.runUrl),
    ...waiverSections(run.waivers),
    contextBlock(context),
  ];
  return {
    level: isAlert ? "alert" : "notice",
    payload: { text, blocks, unfurl_links: false, unfurl_media: false },
  };
}

// ---------------------------------------------------------------------------
// The verified secrets

export function buildVerifiedSecretsPayload(
  context: RunContext,
  locations: readonly string[],
): SlackPayload {
  const scanned = `${context.repo} (${context.branch})`;
  const secrets = plural(locations.length, "secret that still works", "secrets that still work");
  // A location line names its detector, file, line and commit; a file name is untrusted.
  const lines = locations.map((line) => `• ${codeSpan(line.replace(/^•\s*/, ""), 300)}`);
  return {
    text:
      `:rotating_light: Security alert: TruffleHog verified ${secrets} in ` +
      `${escapeMrkdwn(context.repo)} (${escapeMrkdwn(context.branch)}). Revoke each one ` +
      "where it was issued.",
    blocks: [
      header(`:rotating_light: Security alert: verified secrets in ${scanned}`),
      section(
        `*TruffleHog verified ${secrets}.* Revoke each one where it was issued: removing ` +
          "it from the code does not, as it stays in the history.",
      ),
      section(fitLines(lines, 20)),
      contextBlock(context),
    ],
    unfurl_links: false,
    unfurl_media: false,
  };
}

// ---------------------------------------------------------------------------
// The step

async function scanRun(env: Env, context: RunContext): Promise<ScanRun> {
  const download: Step = {
    what: "the download of the jobs' reports",
    outcome: jobResult(env, "DOWNLOAD_OUTCOME"),
  };
  const summarise: Step = {
    what: "the summary step",
    outcome: jobResult(env, "SUMMARY_OUTCOME"),
  };
  const waiverCheck: Step = {
    what: "the waiver check",
    outcome: jobResult(env, "WAIVERS_OUTCOME"),
  };
  const codeScanningRead: Step = {
    what: "the read of the open code scanning alerts",
    outcome: jobResult(env, "CODE_SCANNING_OUTCOME"),
  };
  const secretScanningRead: Step = {
    what: "the read of the open secret scanning alerts",
    outcome: jobResult(env, "SECRET_SCANNING_OUTCOME"),
  };
  return {
    context,
    summary: await readAfter(
      [download, summarise],
      required(env, "SUMMARY_FILE"),
      parseScanSummary,
    ),
    jobs: {
      resolveTags: jobResult(env, "RESOLVE_TAGS_RESULT"),
      trivy: jobResult(env, "TRIVY_RESULT"),
      scout: jobResult(env, "SCOUT_RESULT"),
      pythonAudit: jobResult(env, "PYTHON_AUDIT_RESULT"),
      cargoAudit: jobResult(env, "CARGO_AUDIT_RESULT"),
      dependabotAlerts: jobResult(env, "DEPENDABOT_ALERTS_RESULT"),
    },
    cargoDeny: {
      result: jobResult(env, "CARGO_DENY_RESULT"),
      report: await readAfter([download], required(env, "CARGO_DENY_FILE"), parseCargoDeny),
    },
    dependabot: {
      open: optionalCount(env, "DEPENDABOT_OPEN"),
      oldestDays: optionalCount(env, "DEPENDABOT_OLDEST_DAYS"),
    },
    gitleaks: {
      result: jobResult(env, "GITLEAKS_RESULT"),
      findings: optionalCount(env, "GITLEAKS_FINDINGS"),
    },
    trufflehog: {
      result: jobResult(env, "TRUFFLEHOG_RESULT"),
      verified: optionalCount(env, "TRUFFLEHOG_VERIFIED"),
      locationsPost:
        (env["TRUFFLEHOG_LOCATIONS_POST"] ?? "") === ""
          ? null
          : jobResult(env, "TRUFFLEHOG_LOCATIONS_POST"),
    },
    // A step of this job reads each of these, so there is no job result: the read's outcome
    // decides whether its file is read.
    secretScanning: {
      result: "success",
      report: await readAfter(
        [secretScanningRead],
        required(env, "SECRET_SCANNING_FILE"),
        parseSecretScanning,
      ),
    },
    codeScanning: {
      result: "success",
      report: await readAfter(
        [codeScanningRead],
        required(env, "CODE_SCANNING_FILE"),
        parseCodeScanning,
      ),
    },
    zizmor: {
      result: jobResult(env, "ZIZMOR_RESULT"),
      report: await readAfter([download], required(env, "ZIZMOR_FILE"), parseZizmor),
    },
    waivers: await readAfter([waiverCheck], required(env, "WAIVERS_FILE"), parseWaiverReport),
  };
}

async function readLocations(path: string): Promise<string[]> {
  try {
    const content = await readFile(path, "utf8");
    return content.split("\n").filter((line) => line.trim() !== "");
  } catch (error) {
    if (errorCode(error) === "ENOENT") {
      return [];
    }
    throw error;
  }
}

const NOTICES = ["scan", "verified-secrets"] as const;

async function build(env: Env): Promise<Message | { readonly nothing: string }> {
  const notice = NOTICES.find((known) => known === env["SLACK_NOTICE"]);
  if (notice === undefined) {
    throw new InputError(`SLACK_NOTICE is not one of ${NOTICES.join(", ")}.`);
  }
  const context = runContext(env);
  if (notice === "scan") {
    const message = buildScanMessage(await scanRun(env, context));
    if (message === null) {
      return { nothing: "The security scan found nothing to report, so nothing is posted." };
    }
    return {
      payload: message.payload,
      what: `the security scan's ${message.level}`,
      secretName: SECRET_NAME,
      notConfigured:
        `${SECRET_NAME} is not set on this repository, so the security scan's results were ` +
        "not posted. Add the secret to post them.",
    };
  }
  const locations = await readLocations(required(env, "LOCATIONS_FILE"));
  if (locations.length === 0) {
    return { nothing: "The scan wrote no location of a verified secret, so nothing is posted." };
  }
  return {
    payload: buildVerifiedSecretsPayload(context, locations),
    what: "where the verified secrets are",
    secretName: SECRET_NAME,
    notConfigured:
      `${SECRET_NAME} is not set, so where each verified secret is was not posted. Run ` +
      "LOCATIONS_FILE=/dev/stdout .github/scripts/trufflehog-verified.sh in a clone to see it.",
  };
}

/** Builds the message SLACK_NOTICE names and posts it. Returns the exit code. */
export async function main(io: Io): Promise<number> {
  return runStep(io, () => build(io.env));
}

if (import.meta.main) {
  process.exitCode = await main(processIo());
}
