// Shows how every Slack message looks: `node .github/scripts/slack-previews.ts` runs each
// Slack script over each of its cases, the way a workflow step runs it, and writes what
// it posts to testdata/slack-previews/<message>--<case>.json as
// {message, case, channel, when, payload}. `payload` is null when the script posts
// nothing. It deletes the files of cases that no longer exist, and prints a Slack Block
// Kit Builder link for each message, to see it rendered.
//
// slack-format.test.ts checks that each file is what this script writes today, so a
// change to a message shows as a diff of these files. A new Slack script needs one entry
// in MESSAGES: its main(), the channel it posts to, and its cases. A `fallback` case
// shows what a notify job's last step, in bash, posts in place of its script's message;
// run-failed-step.ts runs that step from the workflow.

import { mkdir, mkdtemp, readdir, rm, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { main as deployMain } from "./deploy-slack.ts";
import { main as gateAlertMain } from "./gate-alert-slack.ts";
import { main as releaseMain } from "./release-slack.ts";
import { runFailedStep } from "./run-failed-step.ts";
import { main as sweepMain, SECRET_NAME as SWEEP_SECRET } from "./scratch-env-sweep-slack.ts";
import { main as securityMain } from "./security-slack.ts";
import { type Io, type SlackPayload, validatePayload } from "./slack.ts";
import { posted, recordingIo, RUNNER_ENV, WEBHOOK } from "./slack-testing.ts";

const TESTDATA = join(import.meta.dirname, "testdata");
export const PREVIEWS_DIR = join(TESTDATA, "slack-previews");
const BLOCK_KIT_BUILDER = "https://app.slack.com/block-kit-builder#";

/**
 * The channels the webhooks post to, each an organization secret: R&D
 * (PERMITIO_RND_SLACK_WEBHOOK_URL) and security (PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL).
 */
export type Channel = "rnd" | "security";

type CaseEnv = Readonly<Record<string, string | undefined>>;

export interface PreviewCase {
  readonly case: string;
  /** One plain sentence: when the script posts this. */
  readonly when: string;
  /** The step's environment on top of the message's; undefined leaves a variable unset. */
  readonly env?: CaseEnv;
  /** Files the script reads: the variable that names each one, and what it holds. */
  readonly files?: Readonly<Record<string, string>>;
  /** What Slack answers the post; it takes it when this is not set. */
  readonly slackAnswer?: SlackAnswer;
  /** What posts it, when that is not the message's script. */
  readonly main?: (io: Io) => Promise<number>;
}

export interface SlackAnswer {
  readonly status: number;
  readonly body: string;
}

export interface PreviewMessage {
  readonly message: string;
  readonly channel: Channel;
  /** The secret that holds the channel's webhook. */
  readonly secretName: string;
  readonly main: (io: Io) => Promise<number>;
  /** The environment every case starts from, on top of the runner's. */
  readonly env: CaseEnv;
  readonly cases: readonly PreviewCase[];
}

export interface Preview {
  readonly message: string;
  readonly case: string;
  readonly channel: Channel;
  readonly when: string;
  /** What the script posts; null when it posts nothing. */
  readonly payload: SlackPayload | null;
  /** For a case where Slack refuses the post: Slack's answer, and what the step logs. */
  readonly slackAnswer?: SlackAnswer;
  readonly log?: readonly string[];
}

// ---------------------------------------------------------------------------
// Inputs

// Text a message must show as written: it must not ping, link, format or break a line.
const SPECIAL =
  "<!channel> @here & *bold* _it_ ~s~ `code` |pipe| <https://evil.example|click> " +
  "‮rtl​\nnext line \u{1F680}";
const LONG_BRANCH = `feature/${"a-very-long-branch-name-".repeat(9)}${SPECIAL}`;

const ABSENT = join(TESTDATA, "slack-previews-absent.json");

// ---------------------------------------------------------------------------
// The security scan's message (security-slack.ts)

const SECURITY_TESTDATA = join(TESTDATA, "security-slack");

/** The files of one of testdata/security-slack's runs: clean, notice or alert. */
function securityFiles(run: "clean" | "notice" | "alert"): CaseEnv {
  const dir = join(SECURITY_TESTDATA, run);
  return {
    SUMMARY_FILE: join(dir, "summary.json"),
    WAIVERS_FILE: join(dir, "waivers.json"),
    CARGO_DENY_FILE: join(dir, "cargo-deny.json"),
    CODE_SCANNING_FILE: join(dir, "code-scanning.json"),
    SECRET_SCANNING_FILE: join(dir, "secret-scanning.json"),
    ZIZMOR_FILE: join(dir, "zizmor.json"),
  };
}

const SECURITY_JOBS = [
  "RESOLVE_TAGS_RESULT",
  "TRIVY_RESULT",
  "SCOUT_RESULT",
  "PYTHON_AUDIT_RESULT",
  "CARGO_AUDIT_RESULT",
  "CARGO_DENY_RESULT",
  "DEPENDABOT_ALERTS_RESULT",
  "GITLEAKS_RESULT",
  "TRUFFLEHOG_RESULT",
  "ZIZMOR_RESULT",
] as const;

/** Every job of the scan ended as `result`. */
function everyJob(result: string): CaseEnv {
  return Object.fromEntries(SECURITY_JOBS.map((name) => [name, result]));
}

const SEVERITY_CYCLE = ["CRITICAL", "HIGH", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] as const;

/** A summary with long, special scanner text, 65 findings and 12 Trivy tags. */
function worstCaseSummary(): string {
  const noCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
  const tags = Array.from({ length: 12 }, (_, index) => ({
    part: "trivy",
    name: "Trivy",
    scope: `pdp-v2:0.9.${index}-${SPECIAL}`,
    complete: index % 3 !== 0,
    note: index % 3 === 0 ? `\`reports/trivy-${index}.json\` is not JSON: ${SPECIAL}` : "",
    counts: { ...noCounts, CRITICAL: index, HIGH: 2 * index, UNKNOWN: 3 },
  }));
  const others = [
    ["scout", "Docker Scout", "pdp-v2:latest"],
    ["python-audit", `Trivy ${SPECIAL}`, `uv.lock and requirements files ${SPECIAL}`],
    ["python-audit", `pip-audit ${SPECIAL}`, `uv.lock ${SPECIAL}`],
    ["cargo-audit", "cargo audit", `Cargo.lock ${SPECIAL}`],
    ["dependabot-alerts", "Dependabot", `open alerts ${SPECIAL}`],
  ].map(([part, name, scope]) => ({
    part,
    name,
    scope,
    complete: true,
    note: "",
    counts: { ...noCounts, HIGH: 40, MEDIUM: 300 },
  }));
  const findings = Array.from({ length: 65 }, (_, index) => ({
    id: index % 10 === 0 ? `CVE-2026-${70000 + index}-${SPECIAL}` : `CVE-2026-${70000 + index}`,
    severity: SEVERITY_CYCLE[index % SEVERITY_CYCLE.length],
    score: index % 4 === 0 ? null : 10 - (index % 10) / 2,
    title: `A long advisory title of many words, ${SPECIAL} ${"and more words ".repeat(8)}`,
    url:
      index % 5 === 0
        ? `javascript:alert(${index})`
        : `https://avd.aquasec.com/nvd/cve-2026-${70000 + index}?a=1&b=${SPECIAL}`,
    remediation: `bump it in the OPA build repo's go.mod ${SPECIAL} ${"then more ".repeat(12)}`,
    packages: Array.from({ length: 5 }, (_, at) => `a-long-package-name-${at}@${index}.0.0`),
    sources: ["Trivy latest", `Trivy 0.9.16 ${SPECIAL}`, "Docker Scout latest", "pip-audit", "x"],
  }));
  return JSON.stringify({
    sources: [...tags, ...others],
    findings,
    cargo_warnings: 17,
    dependabot_waived: 9,
  });
}

/**
 * 30 waivers with long, special ids, files and reasons: the first 15 each have a problem, the
 * first 12 expire soon, and the other 15 are accepted, more than the message lists.
 */
function worstCaseWaivers(): string {
  const id = (index: number) => `CVE-2026-${index}-${SPECIAL}`;
  return JSON.stringify({
    waivers: Array.from({ length: 30 }, (_, index) => ({
      id: id(index),
      where: `.trivyignore.yaml ${SPECIAL}`,
      expires: "2027-06-30",
      accepted: index >= 15,
      reason: `A long reason ${SPECIAL} ${"with many more words ".repeat(12)}`,
    })),
    errors: Array.from(
      { length: 15 },
      (_, index) => `${id(index)} in ${SPECIAL} expired ${"x".repeat(250)}`,
    ),
    expiring: Array.from({ length: 12 }, (_, index) => ({
      id: `CVE-2026-${index}-${SPECIAL}`,
      where: `.trivyignore.yaml ${SPECIAL}`,
      expires: "2027-01-02",
      days: index,
    })),
    warn_days: 30,
  });
}

function worstCaseCodeScanning(): string {
  const severities = ["critical", "high", "error", "medium", "warning", "low", "note", null];
  return JSON.stringify({
    alerts: Array.from({ length: 40 }, (_, index) => ({
      tool: index % 2 === 0 ? `CodeQL ${SPECIAL}` : "Trivy",
      severity: severities[index % severities.length],
      rule: `py/${"a-long-rule-name-".repeat(4)}${index}-${SPECIAL}`,
      url: `https://github.com/permitio/PDP/security/code-scanning/${index}?ref=${SPECIAL}`,
    })),
  });
}

const SECURITY_PREVIEW: PreviewMessage = {
  message: "security",
  channel: "security",
  secretName: "PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL",
  main: securityMain,
  env: {
    GITHUB_EVENT_NAME: "schedule",
    SLACK_NOTICE: "scan",
    ...everyJob("success"),
    DOWNLOAD_OUTCOME: "success",
    SUMMARY_OUTCOME: "success",
    WAIVERS_OUTCOME: "success",
    CODE_SCANNING_OUTCOME: "success",
    SECRET_SCANNING_OUTCOME: "success",
    ...securityFiles("clean"),
    GITLEAKS_FINDINGS: "0",
    TRUFFLEHOG_VERIFIED: "0",
    TRUFFLEHOG_LOCATIONS_POST: "skipped",
    DEPENDABOT_OPEN: "2",
    DEPENDABOT_OLDEST_DAYS: "3",
  },
  cases: [
    {
      case: "nothing-found",
      when:
        "Every part of the scan ran and found nothing to report, so nothing is posted; open " +
        "Dependabot pull requests alone do not post.",
    },
    {
      case: "notice",
      when:
        "The scan finds only findings below HIGH, warnings, accepted or expiring waivers, " +
        "or code scanning and zizmor alerts that do not alert.",
      env: securityFiles("notice"),
    },
    {
      case: "alert",
      when:
        "The scan finds HIGH or CRITICAL advisories, a cargo deny error, an open secret, a " +
        "high CodeQL alert, a High zizmor finding and a broken waiver.",
      env: securityFiles("alert"),
    },
    {
      case: "job-failed",
      when:
        "Every scan found nothing, but the cargo deny job failed and the zizmor job was " +
        "cancelled, each before it wrote its report.",
      env: {
        CARGO_DENY_RESULT: "failure",
        CARGO_DENY_FILE: ABSENT,
        ZIZMOR_RESULT: "cancelled",
        ZIZMOR_FILE: ABSENT,
      },
    },
    {
      case: "verified-secret",
      when: "TruffleHog verified a secret, but the post of where it is failed.",
      env: {
        TRUFFLEHOG_RESULT: "failure",
        TRUFFLEHOG_VERIFIED: "1",
        TRUFFLEHOG_LOCATIONS_POST: "failure",
      },
    },
    {
      case: "post-refused",
      when:
        "Slack refuses the alert, here because the webhook was removed, so the step fails " +
        "and the run shows red.",
      env: securityFiles("alert"),
      slackAnswer: { status: 404, body: "no_service" },
    },
    {
      case: "run-failed",
      when:
        "No part of the scan produced a result, here because the run was cancelled and the " +
        "alerts could not be read, so the alert says the run failed and links it.",
      env: {
        ...everyJob("cancelled"),
        RESOLVE_TAGS_RESULT: "failure",
        DOWNLOAD_OUTCOME: "failure",
        SUMMARY_OUTCOME: "skipped",
        WAIVERS_OUTCOME: "skipped",
        CODE_SCANNING_OUTCOME: "failure",
        SECRET_SCANNING_OUTCOME: "skipped",
        GITLEAKS_FINDINGS: "",
        TRUFFLEHOG_VERIFIED: "",
        TRUFFLEHOG_LOCATIONS_POST: "",
        DEPENDABOT_OPEN: "",
        DEPENDABOT_OLDEST_DAYS: "",
      },
    },
    {
      case: "worst-case",
      when:
        "A test of the limits, not a real run: every part alerts, with 65 findings, long " +
        "lists of everything, special characters and a long branch name.",
      env: {
        GITHUB_REF_NAME: LONG_BRANCH,
        GITLEAKS_RESULT: "failure",
        GITLEAKS_FINDINGS: "120",
        TRUFFLEHOG_RESULT: "failure",
        TRUFFLEHOG_VERIFIED: "3",
        TRUFFLEHOG_LOCATIONS_POST: "failure",
        CARGO_AUDIT_RESULT: "cancelled",
        DEPENDABOT_OPEN: "40",
        DEPENDABOT_OLDEST_DAYS: "120",
      },
      files: {
        SUMMARY_FILE: worstCaseSummary(),
        WAIVERS_FILE: worstCaseWaivers(),
        CODE_SCANNING_FILE: worstCaseCodeScanning(),
        CARGO_DENY_FILE: JSON.stringify({
          advisories: { errors: 31, warnings: 12, notes: 0, helps: 0 },
          bans: { errors: 4, warnings: 9, notes: 0, helps: 0 },
          licenses: { errors: 2, warnings: 0, notes: 0, helps: 207 },
          sources: { errors: 1, warnings: 3, notes: 0, helps: 0 },
        }),
        SECRET_SCANNING_FILE: JSON.stringify({
          alerts: Array.from({ length: 9 }, (_, index) => ({
            type: `A secret type ${SPECIAL}`,
            validity: ["active", "unknown", "inactive"][index % 3],
            url: `https://github.com/permitio/PDP/security/secret-scanning/${index}`,
          })),
        }),
        ZIZMOR_FILE: JSON.stringify({
          findings: Array.from({ length: 14 }, (_, index) => ({
            audit: `an-audit-${index}-${SPECIAL}`,
            severity: ["High", "Medium", "Low", "Informational", "Unknown"][index % 5],
            confidence: "Low",
            url: `https://docs.zizmor.sh/audits/#an-audit-${index}`,
          })),
        }),
      },
    },
    {
      case: "fallback",
      when:
        "The post above did not succeed, here because Node could not be set up, so the " +
        "job's last step posts this with bash, jq and curl.",
      main: runFailedStep("scheduled-security-scan.yml"),
    },
    {
      case: "verified-secrets-locations",
      when:
        "TruffleHog verified secrets; this post, made before the scan's message, says where " +
        "each one is.",
      env: { SLACK_NOTICE: "verified-secrets" },
      files: {
        LOCATIONS_FILE:
          "• Github: tests/conftest_x.py, line 7, commit fedcba987654\n" +
          `• Stripe: docs/${SPECIAL.replaceAll("\n", " ")}.md, line 2, commit 0123456789ab\n`,
      },
    },
  ],
};

// ---------------------------------------------------------------------------
// The messages and their cases

const RELEASE_URL = "https://github.com/permitio/PDP/releases/tag/";
const INDEX_DIGEST = `sha256:${"0123456789abcdef".repeat(4)}`;
// What a run that stopped before the publish passes: the later jobs did not run, and there is
// no index digest.
const NOT_PUBLISHED = { PUBLISH_RESULT: "skipped", VERIFY_RESULT: "skipped", INDEX_DIGEST: "" };

const RELEASE_PREVIEW: PreviewMessage = {
  message: "release",
  channel: "rnd",
  secretName: "PERMITIO_RND_SLACK_WEBHOOK_URL",
  main: releaseMain,
  env: {
    GITHUB_EVENT_NAME: "release",
    GITHUB_REF_NAME: "0.9.17",
    CHECK_RESULT: "success",
    TESTS_RESULT: "success",
    BUILD_RESULT: "success",
    SCAN_RESULT: "success",
    PUBLISH_RESULT: "success",
    VERIFY_RESULT: "success",
    RELEASE_TAG: "0.9.17",
    RELEASE_NAME: "PDP 0.9.17",
    RELEASE_URL: `${RELEASE_URL}0.9.17`,
    RELEASE_PRERELEASE: "false",
    INDEX_DIGEST,
  },
  cases: [
    {
      case: "stable",
      when:
        "Docker Hub has a stable release and its attestations verified, so `latest` points " +
        "to it, and the chart's appVersion is due.",
    },
    {
      case: "post-refused",
      when:
        "Slack refuses the release announcement, so the notify job fails; the image is " +
        "already on Docker Hub.",
      slackAnswer: { status: 400, body: "invalid_payload" },
    },
    {
      case: "pre-release",
      when: "Docker Hub has a pre-release and its attestations verified; `latest` stays.",
      env: {
        GITHUB_REF_NAME: "0.9.18-rc1",
        RELEASE_TAG: "0.9.18-rc1",
        RELEASE_NAME: "",
        RELEASE_URL: `${RELEASE_URL}0.9.18-rc1`,
        RELEASE_PRERELEASE: "true",
      },
    },
    {
      case: "worst-case",
      when:
        "A test of the limits, not a real run: the longest tag and a long name with special " +
        "characters.",
      env: {
        RELEASE_TAG: "v400.1000.20000-beta.123",
        RELEASE_NAME: `${SPECIAL} ${"a long release name ".repeat(20)}`,
        RELEASE_URL: `${RELEASE_URL}v400.1000.20000-beta.123`,
        RELEASE_PRERELEASE: "true",
      },
    },
    {
      case: "check-failed",
      when:
        "check-release refused the tag (not semver, a pre-release flag that does not match " +
        "it, or a commit not on main), so nothing after it ran.",
      env: {
        CHECK_RESULT: "failure",
        TESTS_RESULT: "skipped",
        BUILD_RESULT: "skipped",
        SCAN_RESULT: "skipped",
        ...NOT_PUBLISHED,
      },
    },
    {
      case: "tests-failed",
      when: "The release tests failed, so nothing was built, scanned or published.",
      env: {
        TESTS_RESULT: "failure",
        BUILD_RESULT: "skipped",
        SCAN_RESULT: "skipped",
        ...NOT_PUBLISHED,
      },
    },
    {
      case: "scan-failed",
      when: "The pre-publish scan found an unwaived CRITICAL or HIGH, so nothing was published.",
      env: { SCAN_RESULT: "failure", ...NOT_PUBLISHED },
    },
    {
      case: "publish-failed",
      when: "The image passed its scan, but the push to Docker Hub failed.",
      env: { ...NOT_PUBLISHED, PUBLISH_RESULT: "failure" },
    },
    {
      case: "verify-failed",
      when: "The image is on Docker Hub, but its attestations did not verify.",
      env: { VERIFY_RESULT: "failure" },
    },
    {
      case: "run-cancelled",
      when: "The release run was cancelled while the release tests ran.",
      env: {
        TESTS_RESULT: "cancelled",
        BUILD_RESULT: "skipped",
        SCAN_RESULT: "skipped",
        ...NOT_PUBLISHED,
      },
    },
    {
      case: "failed-worst-case",
      when:
        "A test of the limits, not a real run: a release that failed, with a tag that is not " +
        "a release tag and a long name with special characters.",
      env: {
        RELEASE_TAG: `latest-${SPECIAL}`,
        RELEASE_NAME: `${SPECIAL} ${"a long release name ".repeat(20)}`,
        RELEASE_URL: `${RELEASE_URL}latest`,
        CHECK_RESULT: "failure",
        TESTS_RESULT: "skipped",
        BUILD_RESULT: "skipped",
        SCAN_RESULT: "skipped",
        ...NOT_PUBLISHED,
      },
    },
    {
      case: "fallback",
      when:
        "The release's outcome was not posted, here because the checkout failed after the " +
        "publish, so the job's last step posts this with bash, jq and curl.",
      main: runFailedStep("release.yml"),
    },
  ],
};

// ---------------------------------------------------------------------------
// The production redeploy's message (deploy-slack.ts)

const DEPLOY_PREVIEW: PreviewMessage = {
  message: "deploy",
  channel: "rnd",
  secretName: "PERMITIO_RND_SLACK_WEBHOOK_URL",
  main: deployMain,
  env: {
    GITHUB_EVENT_NAME: "release",
    GITHUB_REF_NAME: "0.9.17",
    DEPLOY_RESULT: "success",
    RELEASE_TAG: "0.9.17",
  },
  cases: [
    {
      case: "passed",
      when:
        "A stable release was published and verified, and the production ECS redeploy " +
        "passed.",
    },
    {
      case: "post-refused",
      when:
        "Slack refuses the notice that the redeploy passed, so the notify-deploy job fails; " +
        "the redeploy is done.",
      slackAnswer: { status: 404, body: "no_service" },
    },
    {
      case: "failed",
      when: "The production ECS redeploy of a published and verified stable release failed.",
      env: { DEPLOY_RESULT: "failure" },
    },
    {
      case: "cancelled",
      when: "The production ECS redeploy was cancelled, or ran past its timeout.",
      env: { DEPLOY_RESULT: "cancelled" },
    },
    {
      case: "worst-case",
      when: "A test of the limits, not a real run: the longest tag, on a redeploy that failed.",
      env: {
        GITHUB_REF_NAME: "v400.1000.20000-beta.123",
        RELEASE_TAG: "v400.1000.20000-beta.123",
        DEPLOY_RESULT: "failure",
      },
    },
    {
      case: "fallback",
      when:
        "The redeploy's outcome was not posted, here because Node could not be set up after " +
        "the redeploy failed, so the job's last step posts this with bash, jq and curl.",
      env: { DEPLOY_RESULT: "failure" },
      main: runFailedStep("release.yml", "notify-deploy"),
    },
  ],
};

// ---------------------------------------------------------------------------
// The gate alerts on main (gate-alert-slack.ts)

/** GATES as `toJSON(needs)` gives it: each gate with its result. */
function gateResults(results: Readonly<Record<string, string>>): string {
  return JSON.stringify(
    Object.fromEntries(
      Object.entries(results).map(([name, result]) => [name, { result, outputs: {} }]),
    ),
  );
}

// The gates tests.yml's notify-ci-failure needs, as a push to main ends them when they all
// pass: dependency-review and helm_test run on pull requests only.
const CI_GATES = {
  changes: "success",
  "pre-commit": "success",
  gitleaks: "success",
  pytests: "success",
  "build-pdp-image": "success",
  "pdp-tester": "success",
  "dependency-review": "skipped",
  "python-audit": "success",
  "rust-ci": "success",
  "cargo-audit": "success",
  "cargo-deny": "success",
  "slack-scripts-test": "success",
  helm_test: "skipped",
};

// What tests.yml's notify-gate-failure passes when docker-scout read its report.
const IMAGE_GATE = {
  GATE_ALERT: "image-gate",
  GATES: gateResults({ "docker-scout": "failure" }),
  SCOUT_PARSE_OK: "true",
  SCOUT_CRITICAL: "2",
  SCOUT_HIGH: "3",
  SCOUT_TOTAL: "41",
  IMAGE_CONTENTS: "success",
};

const GATE_ALERT_PREVIEW: PreviewMessage = {
  message: "gate-alert",
  channel: "rnd",
  secretName: "PERMITIO_RND_SLACK_WEBHOOK_URL",
  main: gateAlertMain,
  env: {
    GITHUB_EVENT_NAME: "push",
    GATE_ALERT: "ci",
    GATES: gateResults({ ...CI_GATES, pytests: "failure" }),
  },
  cases: [
    {
      case: "ci-failed",
      when: "A gate the CI job needs, here pytests, failed on a push to main.",
    },
    {
      case: "ci-several",
      when:
        "Several gates stopped on a push to main: the image build failed, so the tester did " +
        "not run, and cargo deny ran past its time limit.",
      env: {
        GATES: gateResults({
          ...CI_GATES,
          "build-pdp-image": "failure",
          "pdp-tester": "skipped",
          "cargo-deny": "cancelled",
        }),
      },
    },
    {
      case: "ci-nothing-failed",
      when:
        "Every gate passed or did not run, which the job's condition rules out, so nothing " +
        "is posted.",
      env: { GATES: gateResults(CI_GATES) },
    },
    {
      case: "ci-post-refused",
      when:
        "Slack refuses the CI alert, here because the webhook was removed, so the job fails " +
        "and its last step tries to post that the run failed.",
      slackAnswer: { status: 404, body: "no_service" },
    },
    {
      case: "ci-worst-case",
      when:
        "A test of the limits, not a real run: every gate failed or was cancelled, on a long " +
        "branch name with special characters.",
      env: {
        GITHUB_REF_NAME: LONG_BRANCH,
        GATES: gateResults(
          Object.fromEntries(
            Object.keys(CI_GATES).map((name, index) => [
              name,
              index % 2 === 0 ? "failure" : "cancelled",
            ]),
          ),
        ),
      },
    },
    {
      case: "ci-fallback",
      when:
        "The CI alert was not posted, here because Node could not be set up, so the job's " +
        "last step posts this with bash, jq and curl.",
      main: runFailedStep("tests.yml", "notify-ci-failure"),
    },
    {
      case: "image-findings",
      when:
        "The image gate found unwaived CRITICAL and HIGH findings in the image built on a " +
        "push to main.",
      env: IMAGE_GATE,
    },
    {
      case: "image-scan-incomplete",
      when:
        "The image gate ran past its time limit before its report was read, so the scan " +
        "did not complete.",
      env: {
        ...IMAGE_GATE,
        GATES: gateResults({ "docker-scout": "cancelled" }),
        SCOUT_PARSE_OK: "",
        SCOUT_CRITICAL: "",
        SCOUT_HIGH: "",
        SCOUT_TOTAL: "",
        IMAGE_CONTENTS: "",
      },
    },
    {
      case: "image-contents",
      when:
        "The image gate found no unwaived CRITICAL or HIGH finding, but the image ships a " +
        "path outside its allowlist.",
      env: { ...IMAGE_GATE, SCOUT_CRITICAL: "0", SCOUT_HIGH: "0", IMAGE_CONTENTS: "failure" },
    },
    {
      case: "image-other-step",
      when:
        "The image gate found no unwaived CRITICAL or HIGH finding and the contents check " +
        "passed, but another of its steps failed.",
      env: { ...IMAGE_GATE, SCOUT_CRITICAL: "0", SCOUT_HIGH: "0" },
    },
    {
      case: "image-fallback",
      when:
        "The image gate's alert was not posted, here because the checkout failed, so the " +
        "job's last step posts this with bash, jq and curl.",
      main: runFailedStep("tests.yml", "notify-gate-failure"),
    },
    {
      case: "hardening-failed",
      when: "actionlint or zizmor found a problem in a workflow on a push to main.",
      env: {
        GATE_ALERT: "workflow-hardening",
        GATES: gateResults({ "workflow-hardening": "failure" }),
      },
    },
    {
      case: "hardening-fallback",
      when:
        "The Workflow Hardening alert was not posted, here because Node could not be set " +
        "up, so the job's last step posts this with bash, jq and curl.",
      main: runFailedStep("workflow-hardening.yml", "notify-hardening-failure"),
    },
    {
      case: "hardening-cancelled",
      when: "The Workflow Hardening check ran past its time limit on a push to main.",
      env: {
        GATE_ALERT: "workflow-hardening",
        GATES: gateResults({ "workflow-hardening": "cancelled" }),
      },
    },
  ],
};

// ---------------------------------------------------------------------------
// The sweep of leftover scratch environments (scratch-env-sweep-slack.ts)

// The counts are those scratch_envs.py writes as the sweep step's outputs.
const NOT_ALL_DELETED = {
  SWEEP_RESULT: "failure",
  SWEEP_EXIT: "1",
  FOUND: "3",
  DELETED: "2",
  FAILED: "1",
  MODE: "delete",
};
const NO_COUNTS = { SWEEP_EXIT: "", FOUND: "", DELETED: "", FAILED: "" };
// The sweep's one untrusted text is the branch, which the message cuts at 100 characters,
// so the special characters come first.
const HOSTILE_BRANCH = `${SPECIAL} ${"a-very-long-branch-name-".repeat(9)}`;

const SCRATCH_ENV_SWEEP_PREVIEW: PreviewMessage = {
  message: "scratch-env-sweep",
  channel: "rnd",
  secretName: SWEEP_SECRET,
  main: sweepMain,
  env: {
    GITHUB_EVENT_NAME: "schedule",
    MAX_AGE_HOURS: "6",
    SWEEP_RESULT: "success",
    SWEEP_EXIT: "0",
    FOUND: "0",
    DELETED: "0",
    FAILED: "0",
    MODE: "dry-run",
  },
  cases: [
    {
      case: "found-not-deleted",
      when:
        "The sweep finds leftover scratch environments and only lists them, because " +
        "deleting is off.",
      env: { FOUND: "3" },
    },
    {
      case: "deleted",
      when: "The sweep finds leftover scratch environments and deletes every one.",
      env: { FOUND: "4", DELETED: "4", MODE: "delete" },
    },
    {
      case: "could-not-delete",
      when:
        "The sweep deletes the leftovers it finds, but one still exists after its delete, " +
        "so the sweep job fails.",
      env: NOT_ALL_DELETED,
    },
    {
      case: "sweep-did-not-run",
      when:
        "The sweep cannot run, here because the CI project's environments could not be " +
        "listed, so the sweep job fails with no counts.",
      env: { SWEEP_RESULT: "failure", ...NO_COUNTS, SWEEP_EXIT: "2", MODE: "delete" },
    },
    {
      case: "job-stopped",
      when:
        "The sweep job fails before the sweep writes its counts, for example when the " +
        "checkout fails.",
      env: { SWEEP_RESULT: "failure", ...NO_COUNTS, MODE: "" },
    },
    {
      case: "job-cancelled",
      when: "The sweep job is cancelled while the sweep deletes, before it writes its counts.",
      env: { SWEEP_RESULT: "cancelled", ...NO_COUNTS, MODE: "delete" },
    },
    {
      case: "nothing-found",
      when: "A scheduled sweep finds no leftover, so nothing is posted.",
    },
    {
      case: "nothing-found-manual",
      when: "A sweep started by hand finds no leftover.",
      env: { GITHUB_EVENT_NAME: "workflow_dispatch" },
    },
    {
      case: "post-refused",
      when:
        "Slack refuses the sweep alert, here because the webhook was removed, so the notify " +
        "job fails and the run shows red.",
      env: NOT_ALL_DELETED,
      slackAnswer: { status: 404, body: "no_service" },
    },
    {
      case: "worst-case",
      when:
        "A test of the limits, not a real run: large counts and a long branch name that " +
        "starts with special characters.",
      env: {
        ...NOT_ALL_DELETED,
        GITHUB_REF_NAME: HOSTILE_BRANCH,
        FOUND: "123456",
        DELETED: "123000",
        FAILED: "456",
      },
    },
    {
      case: "fallback",
      when:
        "The sweep alert did not succeed, here because the checkout failed, so the job's " +
        "last step posts this with bash, jq and curl.",
      env: NOT_ALL_DELETED,
      main: runFailedStep("scratch-env-sweep.yml"),
    },
  ],
};

export const MESSAGES: readonly PreviewMessage[] = [
  SECURITY_PREVIEW,
  RELEASE_PREVIEW,
  DEPLOY_PREVIEW,
  GATE_ALERT_PREVIEW,
  SCRATCH_ENV_SWEEP_PREVIEW,
];

// ---------------------------------------------------------------------------
// Running the cases

function defined(env: CaseEnv): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [name, value] of Object.entries(env)) {
    if (value !== undefined) {
      result[name] = value;
    }
  }
  return result;
}

/**
 * What the message's script posts for the case: run as a step, with its webhook set. The
 * step must pass, or fail when the case has Slack refuse the post.
 */
async function runCase(message: PreviewMessage, entry: PreviewCase): Promise<Preview> {
  const dir = await mkdtemp(join(tmpdir(), "slack-previews-"));
  try {
    const files: Record<string, string> = {};
    for (const [name, content] of Object.entries(entry.files ?? {})) {
      const path = join(dir, name);
      await writeFile(path, content);
      files[name] = path;
    }
    const env = defined({
      ...RUNNER_ENV,
      [message.secretName]: WEBHOOK,
      ...message.env,
      ...entry.env,
      ...files,
    });
    const answer = entry.slackAnswer;
    const { io, recorded } = recordingIo(
      env,
      answer === undefined ? undefined : [new Response(answer.body, { status: answer.status })],
    );
    const status = await (entry.main ?? message.main)(io);
    const expected = answer === undefined || (answer.status >= 200 && answer.status < 300) ? 0 : 1;
    // A post Slack answers with a 5xx is tried again, with the same payload.
    const payloads = new Set(posted(recorded).map((payload) => JSON.stringify(payload)));
    if (status !== expected || payloads.size > 1) {
      throw new Error(
        `${message.message}--${entry.case}: exit ${status}, not ${expected}, and ` +
          `${payloads.size} different posts. ${recorded.lines.join(" | ")}`,
      );
    }
    const [payload] = posted(recorded);
    return {
      message: message.message,
      case: entry.case,
      channel: message.channel,
      when: entry.when,
      payload: payload === undefined ? null : validatePayload(payload),
      ...(answer === undefined ? {} : { slackAnswer: answer, log: recorded.lines }),
    };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/** Every case of every message, in the order MESSAGES lists them. */
export async function buildPreviews(): Promise<Preview[]> {
  const previews: Preview[] = [];
  for (const message of MESSAGES) {
    for (const entry of message.cases) {
      previews.push(await runCase(message, entry));
    }
  }
  return previews;
}

export function previewFile(preview: Preview): string {
  return `${preview.message}--${preview.case}.json`;
}

export function previewJson(preview: Preview): string {
  return `${JSON.stringify(preview, null, 2)}\n`;
}

/** The Block Kit Builder page that renders the payload's blocks. */
export function blockKitBuilderUrl(payload: SlackPayload): string {
  return `${BLOCK_KIT_BUILDER}${encodeURIComponent(JSON.stringify({ blocks: payload.blocks }))}`;
}

async function writePreviews(): Promise<void> {
  await mkdir(PREVIEWS_DIR, { recursive: true });
  const previews = await buildPreviews();
  const files = new Set(previews.map(previewFile));
  for (const file of await readdir(PREVIEWS_DIR)) {
    if (file.endsWith(".json") && !files.has(file)) {
      await unlink(join(PREVIEWS_DIR, file));
      console.log(`Deleted ${file}: no case writes it.`);
    }
  }
  for (const preview of previews) {
    await writeFile(join(PREVIEWS_DIR, previewFile(preview)), previewJson(preview));
    const shown =
      preview.payload === null ? "nothing is posted" : blockKitBuilderUrl(preview.payload);
    console.log(`${previewFile(preview)}: ${shown}`);
  }
}

if (import.meta.main) {
  await writePreviews();
}
