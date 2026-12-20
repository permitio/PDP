// Posts to the R&D channel that a gate failed or was cancelled on a push to main, through
// slack.ts. Three notify jobs run `node .github/scripts/gate-alert-slack.ts` once the gates
// they watch have ended, and only when one of them failed or, in tests.yml, was cancelled.
// GATE_ALERT picks the alert:
// - image-gate: tests.yml notify-gate-failure, after docker-scout, the image vulnerability
//   gate. It gives the unwaived CRITICAL and HIGH findings in permitio/pdp-v2:next, or says
//   the scan did not complete, which is not a clean image; says when the image contents
//   check failed; and, for a finding, how to fix or waive it.
// - ci: tests.yml notify-ci-failure, after every other gate the CI job needs.
// - workflow-hardening: workflow-hardening.yml notify-hardening-failure, after actionlint
//   and zizmor, when that check failed or was cancelled.
// Each alert names every gate that failed or was cancelled, in words (a job that hits its
// time limit ends cancelled), and ends with the branch, the commit and the run's link. Its
// header and notification text say the alert's subject failed when one of those gates
// failed, and was cancelled when they all were cancelled.
// When none of the gates failed or was cancelled, it posts nothing. Pull requests get no
// alert: their author sees the red check. A release runs tests.yml through release.yml,
// whose own notify job reports the release tests.
//
// Input, through the environment:
// - PERMITIO_RND_SLACK_WEBHOOK_URL: the R&D channel's incoming webhook,
//   https://hooks.slack.com/services/... When it is not set, slack.ts's runStep fails the
//   step on the upstream repository, and skips the post with a notice on a fork or a pull
//   request.
// - GATE_ALERT: image-gate, ci or workflow-hardening.
// - GATES: `${{ toJSON(needs) }}`, each gate the job needs with its `result`.
// - image-gate: SCOUT_PARSE_OK, `true` when docker-scout read its report and `false` or empty
//   otherwise; then SCOUT_CRITICAL, SCOUT_HIGH and SCOUT_TOTAL, the report's counts.
//   IMAGE_CONTENTS: the outcome of the image contents check, empty when docker-scout
//   stopped before it.
// - GITHUB_SERVER_URL, GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_SHA, GITHUB_REF_NAME and
//   GITHUB_EVENT_NAME come from the runner.
//
// Exit codes are runStep's (slack.ts): 0 posted, nothing to post, or no webhook on a fork
// or a pull request (a notice); 1 Slack did not take the message,
// PERMITIO_RND_SLACK_WEBHOOK_URL is not a Slack webhook, or it is not set on the upstream
// repository; 2 an input is missing or invalid, or the message is not valid Block Kit. On
// 1 or 2 the notify job's last step posts that the run failed, without this script.

import {
  type Block,
  codeSpan,
  contextBlock,
  ended,
  type Env,
  escapeMrkdwn,
  header,
  InputError,
  type Io,
  JOB_RESULTS,
  type JobResult,
  matching,
  type Message,
  plural,
  processIo,
  required,
  type RunContext,
  runContext,
  runStep,
  section,
  type SlackPayload,
} from "./slack.ts";

export const SECRET_NAME = "PERMITIO_RND_SLACK_WEBHOOK_URL";
const IMAGE = "permitio/pdp-v2:next";

export const ALERTS = ["image-gate", "ci", "workflow-hardening"] as const;
export type Alert = (typeof ALERTS)[number];

interface Subject {
  /** What failed or was cancelled, as the header and the notification say it. */
  readonly title: string;
  /** What the message is, for the log. */
  readonly what: string;
  /** The gate GATES must have for this alert; null when it may be any. */
  readonly gate: string | null;
}

const SUBJECTS: Readonly<Record<Alert, Subject>> = {
  "image-gate": { title: "Image gate", what: "the image gate's alert", gate: "docker-scout" },
  ci: { title: "CI", what: "the CI alert", gate: null },
  "workflow-hardening": {
    title: "Workflow Hardening",
    what: "the Workflow Hardening alert",
    gate: "workflow-hardening",
  },
};

export interface Gate {
  /** The job's id, as `needs` names it. */
  readonly name: string;
  readonly result: JobResult;
}

export interface FindingCounts {
  /** Unwaived CRITICAL findings. */
  readonly critical: number;
  /** Unwaived HIGH findings. */
  readonly high: number;
  /** Every finding the report lists, waived or not. */
  readonly total: number;
}

/** What docker-scout handed on. */
export interface ImageScan {
  /** The report's counts; null when docker-scout did not read its report. */
  readonly counts: FindingCounts | null;
  readonly contentsFailed: boolean;
}

export interface GateRun {
  readonly alert: Alert;
  readonly context: RunContext;
  readonly gates: readonly Gate[];
  /** What docker-scout handed on, for the image-gate alert; null for the others. */
  readonly scan: ImageScan | null;
}

function isJobResult(value: unknown): value is JobResult {
  return JOB_RESULTS.some((known) => known === value);
}

/** The gates in GATES, `toJSON(needs)`, in its order, each with its result. */
export function parseGates(raw: string): Gate[] {
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    throw new InputError("GATES is not JSON.");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new InputError("GATES is not a JSON object of jobs.");
  }
  const gates = Object.entries(value).map(([name, job]: [string, unknown]): Gate => {
    const result =
      typeof job === "object" && job !== null && "result" in job ? job.result : undefined;
    if (!isJobResult(result)) {
      throw new InputError(
        `GATES gives the ${name} job no result, or one that is not ${JOB_RESULTS.join(", ")}.`,
      );
    }
    return { name, result };
  });
  if (gates.length === 0) {
    throw new InputError("GATES names no job.");
  }
  return gates;
}

function count(env: Env, name: string): number {
  return Number(matching(env, name, /^\d+$/));
}

/** What docker-scout handed on: its counts when it read its report, and the contents check. */
export function readImageScan(env: Env): ImageScan {
  const parsed = env["SCOUT_PARSE_OK"] ?? "";
  if (!["true", "false", ""].includes(parsed)) {
    throw new InputError(`SCOUT_PARSE_OK is "${parsed}", not true, false or empty.`);
  }
  const contents = env["IMAGE_CONTENTS"] ?? "";
  if (contents !== "" && !isJobResult(contents)) {
    throw new InputError(
      `IMAGE_CONTENTS is "${contents}", not empty or one of ${JOB_RESULTS.join(", ")}.`,
    );
  }
  const counts =
    parsed === "true"
      ? {
          critical: count(env, "SCOUT_CRITICAL"),
          high: count(env, "SCOUT_HIGH"),
          total: count(env, "SCOUT_TOTAL"),
        }
      : null;
  return { counts, contentsFailed: contents === "failure" };
}

export function readGateRun(env: Env): GateRun {
  const alert = ALERTS.find((known) => known === env["GATE_ALERT"]);
  if (alert === undefined) {
    throw new InputError(`GATE_ALERT is not one of ${ALERTS.join(", ")}.`);
  }
  const context = runContext(env);
  const gates = parseGates(required(env, "GATES"));
  const gate = SUBJECTS[alert].gate;
  if (gate !== null && !gates.some((known) => known.name === gate)) {
    throw new InputError(`GATES has no ${gate} job, which the ${alert} alert reports.`);
  }
  return { alert, context, gates, scan: alert === "image-gate" ? readImageScan(env) : null };
}

const FIX =
  "*Fix*: upgrade the package, or, only with a written reachability argument, waive the " +
  "CVE in both `.trivyignore.yaml` and `.docker/scout/pdp-v2.vex.json`. " +
  "`docs/image-vulnerability-management.md` says how.";

/** What the image gate found: the findings or that the scan did not complete, and the fix. */
function imageScanBlocks(scan: ImageScan): Block[] {
  const image = codeSpan(IMAGE);
  const lines: string[] = [];
  const severe = scan.counts === null ? 0 : scan.counts.critical + scan.counts.high;
  if (scan.counts === null) {
    lines.push(
      "*The image scan did not complete*: its report was not produced or could not be " +
        "read. That is not a clean image; the run's log says which scanner stopped.",
    );
  } else if (severe > 0) {
    const { critical, high, total } = scan.counts;
    lines.push(
      `*${critical} CRITICAL and ${high} HIGH* unwaived ` +
        `${severe === 1 ? "finding" : "findings"} in ${image} ` +
        `(${plural(total, "finding", "findings")} in the report).`,
    );
  } else {
    lines.push(
      `No unwaived CRITICAL or HIGH finding in ${image} ` +
        `(${plural(scan.counts.total, "finding", "findings")} in the report).`,
    );
  }
  if (scan.contentsFailed) {
    lines.push(
      ":x: *The image contents check failed*: the image ships a path outside its allowlist " +
        "under `/app` or `/config`, or lacks one it needs.",
    );
  } else if (scan.counts !== null && severe === 0) {
    lines.push("The run's log says which step stopped the gate.");
  }
  const blocks = [section(lines.join("\n"))];
  if (severe > 0) {
    blocks.push(section(FIX));
  }
  return blocks;
}

function detailBlocks(run: GateRun): Block[] {
  switch (run.alert) {
    case "image-gate": {
      return run.scan === null ? [] : imageScanBlocks(run.scan);
    }
    case "ci": {
      return [];
    }
    case "workflow-hardening": {
      return [
        section(
          "actionlint or zizmor found a problem in a workflow, or could not run. The run's " +
            "log has the findings.",
        ),
      ];
    }
  }
}

/**
 * The alert naming each gate that failed or was cancelled, with what the alert adds about
 * it; null when every gate passed or did not run. The header and the notification say the
 * alert's subject failed when any of those gates failed, and was cancelled when none did.
 */
export function buildGateAlertPayload(run: GateRun): SlackPayload | null {
  const stopped = run.gates.filter(
    (gate) => gate.result === "failure" || gate.result === "cancelled",
  );
  if (stopped.length === 0) {
    return null;
  }
  const { title } = SUBJECTS[run.alert];
  const { branch, repo } = run.context;
  const anyFailed = stopped.some((gate) => gate.result === "failure");
  const outcome = ended(anyFailed ? "failure" : "cancelled");
  const gates = stopped.map((gate) => `${codeSpan(gate.name)} ${ended(gate.result)}`).join("; ");
  const timedOut = stopped.some((gate) => gate.result === "cancelled")
    ? " A job that hits its time limit ends cancelled."
    : "";
  return {
    text:
      `:rotating_light: ${title} ${outcome} on ${escapeMrkdwn(branch)} in ` +
      `${escapeMrkdwn(repo)}: ${gates}.`,
    blocks: [
      header(`:rotating_light: ${title} ${outcome} on ${branch}`),
      section(`*${escapeMrkdwn(repo)}*: ${gates}.${timedOut}`),
      ...detailBlocks(run),
      contextBlock(run.context),
    ],
    unfurl_links: false,
    unfurl_media: false,
  };
}

/** The alert GATE_ALERT names, or nothing when none of its gates failed or was cancelled. */
export function buildMessage(env: Env): Message | { readonly nothing: string } {
  const run = readGateRun(env);
  const payload = buildGateAlertPayload(run);
  if (payload === null) {
    return { nothing: "No gate failed or was cancelled, so there is nothing to post." };
  }
  const { what } = SUBJECTS[run.alert];
  return {
    payload,
    what,
    secretName: SECRET_NAME,
    notConfigured:
      `${SECRET_NAME} is not set on this repository, so ${what} was not posted. Add the ` +
      "secret to post it.",
  };
}

/** Builds the alert and posts it. Returns the exit code. */
export async function main(io: Io): Promise<number> {
  return runStep(io, async () => buildMessage(io.env));
}

if (import.meta.main) {
  process.exitCode = await main(processIo());
}
