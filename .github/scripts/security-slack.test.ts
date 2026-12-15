// Tests for security-slack.ts: `node --test .github/scripts/security-slack.test.ts`.
// Each test runs the script's main(io) the way the notify job's step runs it, with the
// files it reads in a temporary directory and a recording Io in place of Slack.
// testdata/security-slack holds three runs' files, in the shapes the scan's jobs and
// steps write them: clean (nothing found), notice and alert.
import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { main } from "./security-slack.ts";
import {
  type Block,
  ended,
  escapeMrkdwn,
  JOB_RESULTS,
  type JobResult,
  type SlackPayload,
  TRUNCATED,
  validatePayload,
} from "./slack.ts";
import { posted, recordingIo, RUNNER_ENV, WEBHOOK } from "./slack-testing.ts";

const TESTDATA = join(import.meta.dirname, "testdata", "security-slack");
type Scenario = "clean" | "notice" | "alert";

// Each file the scan's message reads: the variable that names it, and its fixture's name.
const FILES = {
  SUMMARY_FILE: "summary.json",
  WAIVERS_FILE: "waivers.json",
  CARGO_DENY_FILE: "cargo-deny.json",
  CODE_SCANNING_FILE: "code-scanning.json",
  SECRET_SCANNING_FILE: "secret-scanning.json",
  ZIZMOR_FILE: "zizmor.json",
} as const;
type FileVariable = keyof typeof FILES;
const FILE_VARIABLES = Object.keys(FILES) as FileVariable[];

const JOB_VARIABLES = [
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
const STEP_VARIABLES = [
  "DOWNLOAD_OUTCOME",
  "SUMMARY_OUTCOME",
  "WAIVERS_OUTCOME",
  "CODE_SCANNING_OUTCOME",
  "SECRET_SCANNING_OUTCOME",
] as const;

// The fields, in the order the message shows them.
const PARTS = [
  "Trivy",
  "Docker Scout",
  "Python audit",
  "cargo audit",
  "cargo deny",
  "Dependabot alerts",
  "Dependabot pull requests",
  "gitleaks",
  "TruffleHog",
  "GitHub secret scanning",
  "GitHub code scanning",
  "zizmor",
  "Waiver check",
] as const;
type PartName = (typeof PARTS)[number];
const SUMMARY_PARTS: readonly PartName[] = [
  "Trivy",
  "Docker Scout",
  "Python audit",
  "cargo audit",
  "Dependabot alerts",
];

const ALERT_TEXT = ":rotating_light: Security alert: the security scan of permitio/PDP (main): ";
const NOTICE_TEXT =
  ":information_source: Security notice: the security scan of permitio/PDP (main): ";
const RUN_URL = "https://github.com/permitio/PDP/actions/runs/42";
const SECRET_SCANNING_LINK =
  "<https://github.com/permitio/PDP/security/secret-scanning|Secret scanning>";
// The reason of the accepted waiver CVE-2026-30002 in the notice and alert runs.
const BUILD_TOOL_ONLY =
  "Only a build tool uses the affected module, and the image does not ship it.";

/** The notify step's environment for a run that wrote `scenario`'s files, every job passed. */
function scanEnv(scenario: Scenario): Record<string, string> {
  const env: Record<string, string> = {
    ...RUNNER_ENV,
    GITHUB_EVENT_NAME: "schedule",
    SLACK_NOTICE: "scan",
    PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL: WEBHOOK,
    GITLEAKS_FINDINGS: "0",
    TRUFFLEHOG_VERIFIED: "0",
    TRUFFLEHOG_LOCATIONS_POST: "skipped",
    DEPENDABOT_OPEN: "1",
    DEPENDABOT_OLDEST_DAYS: "2",
  };
  for (const name of [...JOB_VARIABLES, ...STEP_VARIABLES]) {
    env[name] = "success";
  }
  for (const name of FILE_VARIABLES) {
    env[name] = join(TESTDATA, scenario, FILES[name]);
  }
  return env;
}

type Json = Record<string, unknown>;

async function fixture(scenario: Scenario, name: FileVariable): Promise<Json> {
  return JSON.parse(await readFile(join(TESTDATA, scenario, FILES[name]), "utf8")) as Json;
}

const CLEAN_SUMMARY = await fixture("clean", "SUMMARY_FILE");
const CLEAN_DENY = await fixture("clean", "CARGO_DENY_FILE");
const CLEAN_WAIVERS = await fixture("clean", "WAIVERS_FILE");

const COUNTS = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };

/** The clean summary with `counts` on the first source of `part`, and `changes` on top. */
function summaryWith(
  part: string,
  counts: Partial<typeof COUNTS>,
  changes: Json = {},
): Json {
  const sources = (CLEAN_SUMMARY["sources"] as Json[]).map((source) => ({ ...source }));
  const source = sources.find((entry) => entry["part"] === part);
  assert.ok(source !== undefined, `no ${part} source`);
  source["counts"] = { ...COUNTS, ...counts };
  return { ...CLEAN_SUMMARY, sources, ...changes };
}

function finding(severity: string, changes: Json = {}): Json {
  return {
    id: `CVE-2026-${severity}`,
    severity,
    score: 5,
    title: "a title",
    url: "https://avd.aquasec.com/nvd/cve-2026-0001",
    remediation: "a release rebuild picks it up",
    packages: ["pkg@1.0.0"],
    sources: ["Trivy latest"],
    ...changes,
  };
}

function denyWith(check: string, counts: Json): Json {
  const current = CLEAN_DENY[check] as Json;
  return { ...CLEAN_DENY, [check]: { ...current, ...counts } };
}

function codeAlert(tool: string, severity: string | null, rule = "py/sql-injection"): Json {
  return {
    tool,
    severity,
    rule,
    url: "https://github.com/permitio/PDP/security/code-scanning/1",
  };
}

/** A `.trivyignore.yaml` waiver as the waiver check writes it: accepted, unless `changes` say. */
function trivyWaiver(id: string, expires: string | null, changes: Json = {}): Json {
  return {
    id,
    where: ".trivyignore.yaml",
    expires,
    accepted: true,
    reason: `${id} is not reachable from the PDP.`,
    ...changes,
  };
}

function zizmorFinding(severity: string): Json {
  return {
    audit: "template-injection",
    severity,
    confidence: "High",
    url: "https://docs.zizmor.sh/audits/#template-injection",
  };
}

interface Run {
  readonly scenario?: Scenario;
  readonly env?: Readonly<Record<string, string>>;
  /** Files written in place of the scenario's: a JSON value, or text as it is. */
  readonly files?: Partial<Record<FileVariable, unknown>>;
  readonly answers?: readonly (Response | Error)[];
}

interface Result {
  readonly status: number;
  readonly payload: SlackPayload | undefined;
  readonly lines: readonly string[];
  readonly calls: number;
  readonly url: string | undefined;
}

/** Runs the scan's step over `run` and returns what it posted and logged. */
async function scan(run: Run = {}): Promise<Result> {
  const dir = await mkdtemp(join(tmpdir(), "security-slack-"));
  const files: Record<string, string> = {};
  for (const [name, content] of Object.entries(run.files ?? {})) {
    const path = join(dir, `${name}.json`);
    await writeFile(path, typeof content === "string" ? content : JSON.stringify(content));
    files[name] = path;
  }
  const env = { ...scanEnv(run.scenario ?? "clean"), ...files, ...run.env };
  const { io, recorded } = recordingIo(env, run.answers);
  const status = await main(io);
  return {
    status,
    payload: posted(recorded)[0],
    lines: recorded.lines,
    calls: recorded.calls.length,
    url: recorded.calls[0]?.url,
  };
}

/** The payload of a run that posted, checked as Slack takes it, with nothing cut to fit. */
async function posts(run: Run = {}): Promise<SlackPayload> {
  const result = await scan(run);
  assert.equal(result.status, 0, result.lines.join("\n"));
  assert.ok(result.payload !== undefined, `nothing was posted: ${result.lines.join("\n")}`);
  assert.deepEqual(validatePayload(result.payload), result.payload);
  assert.ok(!JSON.stringify(result.payload).includes(TRUNCATED), "a text was cut to fit");
  return result.payload;
}

function blockTexts(payload: SlackPayload): string[] {
  return payload.blocks.flatMap((block: Block) => {
    switch (block.type) {
      case "header":
        return [block.text.text];
      case "context":
        return block.elements.map((element) => element.text);
      case "section":
        return "fields" in block ? block.fields.map((entry) => entry.text) : [block.text.text];
    }
  });
}

function fieldTexts(payload: SlackPayload): string[] {
  return payload.blocks.flatMap((block) =>
    block.type === "section" && "fields" in block ? block.fields.map((entry) => entry.text) : [],
  );
}

/** A part's field: the emoji it opens with, and its text after the title line. */
function field(payload: SlackPayload, name: PartName): { emoji: string; body: string } {
  for (const text of fieldTexts(payload)) {
    const match = /^(:[a-z_]+:) \*([^*]+)\*[^\n]*\n([\s\S]*)$/.exec(text);
    if (match?.[2] === name) {
      return { emoji: match[1] ?? "", body: match[3] ?? "" };
    }
  }
  return assert.fail(`no field ${name}`);
}

function emojis(payload: SlackPayload): Record<string, string> {
  return Object.fromEntries(PARTS.map((name) => [name, field(payload, name).emoji]));
}

/** What every part shows for the clean run: the Dependabot queue has one pull request. */
const CLEAN_EMOJIS: Readonly<Record<PartName, string>> = Object.fromEntries(
  PARTS.map((name) => [
    name,
    name === "Dependabot pull requests" ? ":inbox_tray:" : ":white_check_mark:",
  ]),
) as Record<PartName, string>;

function section(payload: SlackPayload, title: string): string {
  const found = blockTexts(payload).find((text) => text.startsWith(title));
  assert.ok(found !== undefined, `no section ${title}`);
  return found;
}

// ---------------------------------------------------------------------------

describe("the scan's message: nothing to post", () => {
  it("posts nothing when every part ran and found nothing", async () => {
    const result = await scan();
    assert.equal(result.status, 0);
    assert.equal(result.calls, 0);
    assert.deepEqual(result.lines, [
      "The security scan found nothing to report, so nothing is posted.",
    ]);
  });

  for (const [open, oldest] of [
    ["0", ""],
    ["5", "0"],
    ["5", "7"],
    ["5", ""],
  ] as const) {
    it(`posts nothing for ${open} open Dependabot pull requests, oldest ${oldest}`, async () => {
      const result = await scan({
        env: { DEPENDABOT_OPEN: open, DEPENDABOT_OLDEST_DAYS: oldest },
      });
      assert.equal(result.status, 0);
      assert.equal(result.calls, 0);
    });
  }
});

describe("the scan's message: a notice", () => {
  it("gives the notice run's findings, warnings and waivers a notice", async () => {
    const payload = await posts({ scenario: "notice" });
    assert.equal(payload.blocks[0]?.type, "section", "a notice has no header");
    assert.equal(
      payload.text,
      `${NOTICE_TEXT}3 findings below HIGH; 2 cargo audit warnings; 3 cargo deny warnings; ` +
        "1 waived Dependabot alert; 2 other code scanning alerts; 1 zizmor finding below " +
        "High; 1 accepted waiver; 1 waiver expiring within 30 days.",
    );
    assert.deepEqual(emojis(payload), {
      ...CLEAN_EMOJIS,
      Trivy: ":information_source:",
      "Python audit": ":information_source:",
      "cargo audit": ":information_source:",
      "cargo deny": ":information_source:",
      "Dependabot alerts": ":information_source:",
      "GitHub code scanning": ":information_source:",
      zizmor: ":information_source:",
      "Waiver check": ":information_source:",
    });
    assert.equal(
      field(payload, "Trivy").body,
      "`pdp-v2:latest`: 1 medium, 1 low\n`pdp-v2:0.9.16`: 1 medium",
    );
    // Each source on a line of its own, its scope as written: a path keeps its underscores.
    assert.equal(
      field(payload, "Python audit").body,
      "Trivy on `uv.lock and requirements files`: clean\npip-audit on `uv.lock`: 1 unknown\n" +
        "pip-audit on `test_offline_mode/requirements.txt`: clean",
    );
    assert.equal(
      field(payload, "cargo audit").body,
      "Cargo.lock: clean\n2 warnings: unmaintained or yanked crates.",
    );
    assert.equal(field(payload, "cargo deny").body, "advisories: 2 warnings\nbans: 1 warning");
    assert.equal(
      field(payload, "Dependabot alerts").body,
      "all ecosystems: clean\n1 alert waived.",
    );
    assert.equal(
      field(payload, "Waiver check").body,
      "1 waiver accepted, 1 expiring within 30 days.",
    );
    assert.equal(
      section(payload, "*Waivers to fix or renew*"),
      "*Waivers to fix or renew*\n" +
        "• `CVE-2026-30001` in `.trivyignore.yaml` expires 2027-01-02, in 18 days",
    );
    // The expiring waiver is listed once, above, and not again as accepted.
    assert.equal(
      section(payload, "*Accepted waivers*"),
      "*Accepted waivers*\n• `CVE-2026-30002` until 2027-06-30, in `.trivyignore.yaml` — " +
        BUILD_TOOL_ONLY,
    );
  });

  // Each from the clean run, with one change that makes it a notice.
  const notices: [string, Run, PartName, string][] = [
    [
      "a MEDIUM finding",
      {
        files: {
          SUMMARY_FILE: summaryWith("trivy", { MEDIUM: 1 }, { findings: [finding("MEDIUM")] }),
        },
      },
      "Trivy",
      "1 finding below HIGH",
    ],
    [
      "a LOW finding",
      { files: { SUMMARY_FILE: summaryWith("scout", { LOW: 1 }, { findings: [finding("LOW")] }) } },
      "Docker Scout",
      "1 finding below HIGH",
    ],
    [
      "an UNKNOWN finding (pip-audit gives no severity)",
      {
        files: {
          SUMMARY_FILE: summaryWith(
            "python-audit",
            { UNKNOWN: 1 },
            { findings: [finding("UNKNOWN", { score: null })] },
          ),
        },
      },
      "Python audit",
      "1 finding below HIGH",
    ],
    [
      "cargo audit warnings",
      { files: { SUMMARY_FILE: { ...CLEAN_SUMMARY, cargo_warnings: 1 } } },
      "cargo audit",
      "1 cargo audit warning",
    ],
    [
      "cargo deny warnings",
      { files: { CARGO_DENY_FILE: denyWith("licenses", { warnings: 4 }) } },
      "cargo deny",
      "4 cargo deny warnings",
    ],
    [
      "an accepted waiver",
      {
        files: {
          WAIVERS_FILE: { ...CLEAN_WAIVERS, waivers: [trivyWaiver("CVE-2026-1", "2027-06-30")] },
        },
      },
      "Waiver check",
      "1 accepted waiver",
    ],
    [
      "a waiver expiring within warn_days",
      {
        files: {
          WAIVERS_FILE: {
            ...CLEAN_WAIVERS,
            expiring: [
              { id: "CVE-2026-1", where: ".trivyignore.yaml", expires: "2026-12-15", days: 0 },
            ],
            warn_days: 14,
          },
        },
      },
      "Waiver check",
      "1 waiver expiring within 14 days",
    ],
    [
      "a waived Dependabot alert",
      { files: { SUMMARY_FILE: { ...CLEAN_SUMMARY, dependabot_waived: 2 } } },
      "Dependabot alerts",
      "2 waived Dependabot alerts",
    ],
    // GitHub gives a rule with no severity as null or as "none".
    ...(["medium", "warning", "low", "note", "none", null] as const).map(
      (severity): [string, Run, PartName, string] => [
        `a ${severity ?? "null"} CodeQL alert`,
        { files: { CODE_SCANNING_FILE: { alerts: [codeAlert("CodeQL", severity)] } } },
        "GitHub code scanning",
        "1 other code scanning alert",
      ],
    ),
    // `Trivy` and `Docker Scout` as GitHub names them on this repository, then as it might.
    ...(["Trivy", "Docker Scout", "TRIVY", " docker scout "] as const).map(
      (tool): [string, Run, PartName, string] => [
        `a critical alert from ${JSON.stringify(tool)}, which its own part reports`,
        { files: { CODE_SCANNING_FILE: { alerts: [codeAlert(tool, "critical", "CVE-1")] } } },
        "GitHub code scanning",
        "1 other code scanning alert",
      ],
    ),
    ...(["Medium", "Low", "Informational", "Unknown"] as const).map(
      (severity): [string, Run, PartName, string] => [
        `a ${severity} zizmor finding`,
        { files: { ZIZMOR_FILE: { findings: [zizmorFinding(severity)] } } },
        "zizmor",
        "1 zizmor finding below High",
      ],
    ),
  ];
  for (const [what, run, part, phrase] of notices) {
    it(`gives ${what} a notice, marking ${part} alone`, async () => {
      const payload = await posts(run);
      assert.equal(payload.text, `${NOTICE_TEXT}${phrase}.`);
      assert.deepEqual(emojis(payload), { ...CLEAN_EMOJIS, [part]: ":information_source:" });
    });
  }
});

describe("the scan's message: an alert", () => {
  it("alerts on the alert run's findings, listing them worst first", async () => {
    const payload = await posts({ scenario: "alert" });
    assert.deepEqual(payload.blocks[0], {
      type: "header",
      text: {
        type: "plain_text",
        text: ":rotating_light: Security alert: permitio/PDP (main)",
        emoji: true,
      },
    });
    assert.ok(payload.text.startsWith(`${ALERT_TEXT}3 HIGH/CRITICAL findings; `), payload.text);
    assert.equal(
      section(payload, "*4 findings*"),
      "*4 findings*, worst first\n" +
        "• *CRITICAL 9.8* <https://avd.aquasec.com/nvd/cve-2026-51001|CVE-2026-51001> " +
        "`libssl3@3.5.7-r0, libcrypto3@3.5.7-r0` — openssl: buffer overflow in X.509 name " +
        "checks. fix: 3.5.8-r0, a release rebuild picks it up. " +
        "_(Trivy latest, Docker Scout latest)_\n" +
        "• *HIGH 8.1* <https://github.com/advisories/GHSA-4f6p-9x2r-c8hq|GHSA-4f6p-9x2r-c8hq> " +
        "`aiohttp@3.13.2` — Path traversal when serving static files. fixed in 3.13.4; update " +
        "it in uv.lock. _(Trivy, pip-audit, Dependabot)_\n" +
        "• *HIGH 7.5* <https://avd.aquasec.com/nvd/cve-2026-51002|CVE-2026-51002> " +
        "`golang.org/x/net@v0.46.0` — golang.org/x/net: excessive memory use parsing HTTP/2 " +
        "headers. bump it in the OPA build repo's go.mod, then move its pin in tests.yml and " +
        "release.yml, unless main's pin already has the fix. _(Trivy 0.9.16)_\n" +
        "• *MEDIUM 5.9* <https://avd.aquasec.com/nvd/cve-2026-51003|CVE-2026-51003> " +
        "`sqlite-libs@3.50.4-r0` — sqlite: integer overflow in a JSON function. fix: " +
        "3.50.4-r1, a release rebuild picks it up. _(Trivy latest)_",
    );
    assert.equal(
      section(payload, "*Waivers to fix or renew*"),
      "*Waivers to fix or renew*\n:x: CVE-2026-30003 in .trivyignore.yaml expired on " +
        "2026-12-01. Re-check whether the fix is reachable now, then push the date out or " +
        "delete the waiver.",
    );
    // The expired waiver is a problem, not an accepted waiver.
    assert.equal(
      section(payload, "*Accepted waivers*"),
      "*Accepted waivers*\n• `CVE-2026-30002` until 2027-06-30, in `.trivyignore.yaml` — " +
        BUILD_TOOL_ONLY,
    );
    // Each type once, and no link to a single alert: GitHub lists them.
    assert.equal(
      field(payload, "GitHub secret scanning").body,
      "3 open alerts, 1 active: Slack Incoming Webhook URL and GitHub Personal Access " +
        `Token.\n${SECRET_SCANNING_LINK} lists each one.`,
    );
    assert.equal(
      field(payload, "GitHub code scanning").body,
      "3 open alerts: 2 critical, 1 high.\n" +
        "2 of them from Trivy or Docker Scout, which their own parts report.\n" +
        "• <https://github.com/permitio/PDP/security/code-scanning/41|py/path-injection> " +
        "(CodeQL, high)",
    );
    assert.equal(
      field(payload, "zizmor").body,
      "2 findings: 1 high, 1 medium.\n" +
        "• <https://docs.zizmor.sh/audits/#known-vulnerable-actions|known-vulnerable-actions>, " +
        "confidence high",
    );
  });

  it("counts the open secret scanning alerts and names each type once, at most five", async () => {
    const alerts = ["A", "B", "A", "C", "D", "E", "F", "G"].map((name, index) => ({
      type: `Type ${name}`,
      validity: index < 2 ? "active" : "unknown",
      url: `https://github.com/permitio/PDP/security/secret-scanning/${index}`,
    }));
    const payload = await posts({ files: { SECRET_SCANNING_FILE: { alerts } } });
    assert.equal(
      field(payload, "GitHub secret scanning").body,
      "8 open alerts, 2 active: Type A, Type B, Type C, Type D, Type E and 2 more.\n" +
        `${SECRET_SCANNING_LINK} lists each one.`,
    );
    assert.ok(!JSON.stringify(payload).includes("secret-scanning/0"), "an alert's own link");
  });

  it("reads a secret scanning report whose alerts have no link", async () => {
    const payload = await posts({
      files: {
        SECRET_SCANNING_FILE: {
          alerts: [
            { type: "GitHub Personal Access Token", validity: "inactive" },
            { type: "Slack Incoming Webhook URL", validity: "unknown" },
          ],
        },
      },
    });
    assert.equal(
      field(payload, "GitHub secret scanning").body,
      "2 open alerts, none active: GitHub Personal Access Token and Slack Incoming Webhook " +
        `URL.\n${SECRET_SCANNING_LINK} lists each one.`,
    );
  });

  it("says how to see where gitleaks found something, which stays in the job", async () => {
    const payload = await posts({ env: { GITLEAKS_FINDINGS: "2" } });
    assert.equal(
      field(payload, "gitleaks").body,
      "2 findings in the history. Run `gitleaks git --redact -v` in a clone to see where.",
    );
    assert.ok(!JSON.stringify(payload).includes("code scanning to review"));
    const cancelled = await posts({ env: { GITLEAKS_RESULT: "cancelled" } });
    assert.equal(
      field(cancelled, "gitleaks").body,
      "No finding in the history.\nThe job was cancelled after counting; the run's log says why.",
    );
  });

  // Each from the clean run, with one change that finds something to alert on.
  const found: [string, Run, PartName, string][] = [
    [
      "a CRITICAL finding",
      {
        files: {
          SUMMARY_FILE: summaryWith("trivy", { CRITICAL: 1 }, { findings: [finding("CRITICAL")] }),
        },
      },
      "Trivy",
      "1 HIGH/CRITICAL finding",
    ],
    [
      "a HIGH finding",
      {
        files: {
          SUMMARY_FILE: summaryWith(
            "dependabot-alerts",
            { HIGH: 1 },
            { findings: [finding("HIGH")] },
          ),
        },
      },
      "Dependabot alerts",
      "1 HIGH/CRITICAL finding",
    ],
    ["gitleaks findings", { env: { GITLEAKS_FINDINGS: "2" } }, "gitleaks", "2 gitleaks findings"],
    [
      "a verified secret",
      {
        env: {
          TRUFFLEHOG_RESULT: "failure",
          TRUFFLEHOG_VERIFIED: "1",
          TRUFFLEHOG_LOCATIONS_POST: "success",
        },
      },
      "TruffleHog",
      "1 verified secret",
    ],
    ...(["active", "unknown", "inactive"] as const).map(
      (validity): [string, Run, PartName, string] => [
        `an open ${validity} secret scanning alert`,
        {
          files: {
            SECRET_SCANNING_FILE: {
              alerts: [{ type: "GitHub Personal Access Token", validity, url: RUN_URL }],
            },
          },
        },
        "GitHub secret scanning",
        "1 open secret scanning alert",
      ],
    ),
    ...(["advisories", "bans", "licenses", "sources"] as const).map(
      (check): [string, Run, PartName, string] => [
        `a cargo deny error in ${check}`,
        { files: { CARGO_DENY_FILE: denyWith(check, { errors: 1 }) } },
        "cargo deny",
        "1 cargo deny error",
      ],
    ),
    ...(
      [
        ["CodeQL", "critical"],
        ["CodeQL", "high"],
        ["CodeQL", "error"],
        ["Semgrep OSS", "high"],
        // gitleaks uploads nothing, so an alert under its name has no part to report it.
        ["gitleaks", "error"],
      ] as const
    ).map(([tool, severity]): [string, Run, PartName, string] => [
      `a ${severity} alert from ${tool}`,
      { files: { CODE_SCANNING_FILE: { alerts: [codeAlert(tool, severity)] } } },
      "GitHub code scanning",
      "1 code scanning alert at critical, high or error",
    ]),
    [
      "a High zizmor finding",
      { files: { ZIZMOR_FILE: { findings: [zizmorFinding("High")] } } },
      "zizmor",
      "1 High zizmor finding",
    ],
    [
      "a waiver error",
      { files: { WAIVERS_FILE: { ...CLEAN_WAIVERS, errors: ["CVE-1 is in one file only"] } } },
      "Waiver check",
      "1 waiver problem",
    ],
    [
      "a Dependabot pull request older than 7 days",
      { env: { DEPENDABOT_OPEN: "3", DEPENDABOT_OLDEST_DAYS: "8" } },
      "Dependabot pull requests",
      "a Dependabot pull request open for 8 days",
    ],
  ];
  for (const [what, run, part, phrase] of found) {
    it(`alerts on ${what}, marking ${part} alone`, async () => {
      const payload = await posts(run);
      assert.equal(payload.blocks[0]?.type, "header");
      assert.equal(payload.text, `${ALERT_TEXT}${phrase}.`);
      assert.deepEqual(emojis(payload), { ...CLEAN_EMOJIS, [part]: ":rotating_light:" });
    });
  }

  it("says where the verified secrets are, or why that was not posted", async () => {
    const verified = { TRUFFLEHOG_RESULT: "failure", TRUFFLEHOG_VERIFIED: "2" };
    const announced = await posts({ env: { ...verified, TRUFFLEHOG_LOCATIONS_POST: "success" } });
    assert.equal(
      field(announced, "TruffleHog").body,
      "2 secrets in the history still work. Revoke each one where it was issued.\n" +
        "Where each one is was posted before this message.",
    );
    for (const [post, how] of [
      ["failure", "failed"],
      ["cancelled", "was cancelled"],
      ["", "did not run"],
    ] as const) {
      const payload = await posts({ env: { ...verified, TRUFFLEHOG_LOCATIONS_POST: post } });
      assert.ok(
        field(payload, "TruffleHog").body.includes(
          `:x: Where each one is was not posted: that step ${how}. Run ` +
            "`LOCATIONS_FILE=/dev/stdout .github/scripts/trufflehog-verified.sh` in a clone",
        ),
      );
    }
  });
});

describe("the scan's message: a part with no result", () => {
  function expectFailed(payload: SlackPayload, parts: readonly PartName[], phrases: string[]) {
    assert.equal(payload.blocks[0]?.type, "header");
    assert.equal(payload.text, `${ALERT_TEXT}${phrases.join("; ")}.`);
    const expected: Record<string, string> = { ...CLEAN_EMOJIS };
    for (const part of parts) {
      expected[part] = ":x:";
    }
    assert.deepEqual(emojis(payload), expected);
  }

  // Each job, the part it feeds, and the phrase a run without its result gives.
  const jobs: [(typeof JOB_VARIABLES)[number], PartName, (result: JobResult) => string][] = [
    ["RESOLVE_TAGS_RESULT", "Trivy", (result) => `a resolve-tags job that ${ended(result)}`],
    ["TRIVY_RESULT", "Trivy", (result) => `a Trivy job that ${ended(result)}`],
    ["SCOUT_RESULT", "Docker Scout", (result) => `a Docker Scout job that ${ended(result)}`],
    ["PYTHON_AUDIT_RESULT", "Python audit", (result) => `a Python audit job that ${ended(result)}`],
    ["CARGO_AUDIT_RESULT", "cargo audit", (result) => `a cargo audit job that ${ended(result)}`],
    ["CARGO_DENY_RESULT", "cargo deny", (result) => `a cargo deny job that ${ended(result)}`],
    [
      "DEPENDABOT_ALERTS_RESULT",
      "Dependabot alerts",
      (result) => `a Dependabot alerts job that ${ended(result)}`,
    ],
    ["ZIZMOR_RESULT", "zizmor", (result) => `a zizmor job that ${ended(result)}`],
    ["GITLEAKS_RESULT", "gitleaks", (result) => `a gitleaks job that ${ended(result)}`],
    ["TRUFFLEHOG_RESULT", "TruffleHog", () => "a TruffleHog scan that did not complete"],
  ];
  for (const [variable, part, phrase] of jobs) {
    for (const result of JOB_RESULTS.filter((known) => known !== "success")) {
      it(`alerts when ${variable} is ${result}, marking ${part} alone`, async () => {
        const payload = await posts({ env: { [variable]: result } });
        expectFailed(payload, [part], [phrase(result)]);
      });
    }
  }

  it("names each job that did not succeed in its field", async () => {
    const payload = await posts({
      env: { RESOLVE_TAGS_RESULT: "failure", TRIVY_RESULT: "skipped", ZIZMOR_RESULT: "cancelled" },
    });
    assert.equal(
      field(payload, "Trivy").body,
      "`pdp-v2:latest`: clean\n`pdp-v2:0.9.16`: clean\n" +
        "The resolve-tags job failed.\nThe Trivy job did not run.",
    );
    assert.equal(
      field(payload, "zizmor").body,
      "clean\nThe job was cancelled after writing its report; the run's log says why.",
    );
  });

  const reportNames: Record<FileVariable, readonly PartName[]> = {
    SUMMARY_FILE: SUMMARY_PARTS,
    WAIVERS_FILE: ["Waiver check"],
    CARGO_DENY_FILE: ["cargo deny"],
    CODE_SCANNING_FILE: ["GitHub code scanning"],
    SECRET_SCANNING_FILE: ["GitHub secret scanning"],
    ZIZMOR_FILE: ["zizmor"],
  };
  const missingPhrase = (part: PartName) =>
    part === "Waiver check"
      ? "a waiver check that left no report"
      : `a ${part} scan that left no report`;
  const unreadablePhrase = (part: PartName) =>
    part === "Waiver check"
      ? "a waiver report that could not be read"
      : `a ${part} report that could not be read`;

  for (const variable of FILE_VARIABLES) {
    const parts = reportNames[variable];
    it(`alerts when ${variable} is missing, marking ${parts.join(", ")}`, async () => {
      const payload = await posts({ env: { [variable]: join(TESTDATA, "absent.json") } });
      expectFailed(payload, parts, parts.map(missingPhrase));
      assert.match(field(payload, parts[0] ?? "Trivy").body, /^No report: /);
    });

    const unreadable: [string, string | null, RegExp][] = [
      ["not JSON", "{not json", /it is not JSON\.$/],
      ["JSON of another shape", "[]", /is not a JSON object\.$/],
      ["empty", "", /it is not JSON\.$/],
      ["a directory", null, /it could not be opened \(EISDIR\)\.$/],
    ];
    for (const [what, content, reason] of unreadable) {
      it(`alerts when ${variable} is ${what}`, async () => {
        const dir = await mkdtemp(join(tmpdir(), "security-slack-"));
        let path = dir;
        if (content !== null) {
          path = join(dir, "report.json");
          await writeFile(path, content);
        }
        const payload = await posts({ env: { [variable]: path } });
        expectFailed(payload, parts, parts.map(unreadablePhrase));
        for (const part of parts) {
          const { body } = field(payload, part);
          assert.match(body, /The report could not be read: /);
          assert.match(body.split("\n").at(-1) ?? "", reason);
        }
      });
    }
  }

  // A report whose shape is wrong in one place: each is unreadable, and says where.
  const misshapen: [FileVariable, unknown, string][] = [
    [
      "SUMMARY_FILE",
      { ...CLEAN_SUMMARY, sources: [{ part: "trivy", counts: COUNTS }] },
      "sources[0] has no text name.",
    ],
    [
      "SUMMARY_FILE",
      summaryWith("trivy", {}, { findings: [finding("SEVERE")] }),
      "findings[0] has no severity of CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN.",
    ],
    [
      "SUMMARY_FILE",
      summaryWith("trivy", {}, { findings: [finding("HIGH", { score: "7.5" })] }),
      "findings[0] has a score that is neither a number nor null.",
    ],
    [
      "SUMMARY_FILE",
      { ...CLEAN_SUMMARY, cargo_warnings: -1 },
      "The scan summary has no count cargo_warnings.",
    ],
    [
      "SUMMARY_FILE",
      { ...CLEAN_SUMMARY, sources: [{ ...(CLEAN_SUMMARY["sources"] as Json[])[0], part: "npm" }] },
      "sources[0] has no part of trivy, scout, python-audit, cargo-audit, dependabot-alerts.",
    ],
    [
      "WAIVERS_FILE",
      { ...CLEAN_WAIVERS, errors: [1] },
      "The waiver report has a errors that is not all text.",
    ],
    [
      "WAIVERS_FILE",
      { ...CLEAN_WAIVERS, waivers: [trivyWaiver("CVE-1", "2027-06-30", { accepted: "yes" })] },
      "waivers[0] has no true or false accepted.",
    ],
    [
      "WAIVERS_FILE",
      { ...CLEAN_WAIVERS, waivers: [trivyWaiver("CVE-1", "2027-06-30", { reason: null })] },
      "waivers[0] has no text reason.",
    ],
    [
      "WAIVERS_FILE",
      { ...CLEAN_WAIVERS, waivers: [trivyWaiver("CVE-1", null)] },
      "waivers[0] is accepted without an expiry date and a reason.",
    ],
    [
      "WAIVERS_FILE",
      { ...CLEAN_WAIVERS, waivers: [trivyWaiver("CVE-1", "2027-06-30", { reason: " " })] },
      "waivers[0] is accepted without an expiry date and a reason.",
    ],
    [
      "CARGO_DENY_FILE",
      { advisories: CLEAN_DENY["advisories"] },
      "The cargo deny summary's bans is not a JSON object.",
    ],
    [
      "CODE_SCANNING_FILE",
      { alerts: [codeAlert("CodeQL", "severe")] },
      "alerts[0] has no severity of critical, high, error, medium, warning, low, note.",
    ],
    [
      "SECRET_SCANNING_FILE",
      { alerts: [{ type: "token", validity: "revoked", url: RUN_URL }] },
      "alerts[0] has no validity of active, unknown, inactive.",
    ],
    [
      "ZIZMOR_FILE",
      { findings: [{ ...zizmorFinding("High"), confidence: "Certain" }] },
      "findings[0] has no confidence of High, Medium, Low, Unknown.",
    ],
  ];
  for (const [variable, content, reason] of misshapen) {
    it(`calls ${variable} unreadable when ${reason}`, async () => {
      const parts = reportNames[variable];
      const payload = await posts({ files: { [variable]: content } });
      expectFailed(payload, parts, parts.map(unreadablePhrase));
      assert.ok(field(payload, parts[0] ?? "Trivy").body.endsWith(escapeMrkdwn(reason, 200)));
    });
  }

  // The notify job's steps: one that did not succeed makes each file it writes unreadable.
  const steps: [(typeof STEP_VARIABLES)[number], readonly PartName[], string][] = [
    [
      "DOWNLOAD_OUTCOME",
      [...SUMMARY_PARTS, "cargo deny", "zizmor"],
      "the download of the jobs' reports",
    ],
    ["SUMMARY_OUTCOME", SUMMARY_PARTS, "the summary step"],
    ["WAIVERS_OUTCOME", ["Waiver check"], "the waiver check"],
    [
      "CODE_SCANNING_OUTCOME",
      ["GitHub code scanning"],
      "the read of the open code scanning alerts",
    ],
    [
      "SECRET_SCANNING_OUTCOME",
      ["GitHub secret scanning"],
      "the read of the open secret scanning alerts",
    ],
  ];
  for (const [variable, parts, step] of steps) {
    for (const outcome of JOB_RESULTS.filter((known) => known !== "success")) {
      it(`calls each file ${variable}=${outcome} writes unreadable`, async () => {
        const payload = await posts({ env: { [variable]: outcome } });
        assert.equal(payload.blocks[0]?.type, "header");
        for (const name of PARTS) {
          const { emoji, body } = field(payload, name);
          if (parts.includes(name)) {
            assert.equal(emoji, ":x:", name);
            assert.equal(
              body.split("\n").at(-1),
              `The report could not be read: ${step} ${ended(outcome)}.`,
            );
          } else {
            assert.equal(emoji, CLEAN_EMOJIS[name], name);
          }
        }
      });
    }
  }

  for (const [part, name] of [
    ["trivy", "Trivy"],
    ["scout", "Docker Scout"],
    ["python-audit", "Python audit"],
    ["cargo-audit", "cargo audit"],
    ["dependabot-alerts", "Dependabot alerts"],
  ] as const) {
    it(`alerts on an incomplete ${part} source, with its note`, async () => {
      const sources = (CLEAN_SUMMARY["sources"] as Json[]).map((source) =>
        source["part"] === part ? { ...source, complete: false, note: "no report" } : source,
      );
      const payload = await posts({ files: { SUMMARY_FILE: { ...CLEAN_SUMMARY, sources } } });
      expectFailed(payload, [name], [`an incomplete ${name} scan`]);
      assert.match(field(payload, name).body, /: incomplete \(no report\)/);
    });

    it(`alerts when the summary has no ${part} source`, async () => {
      const sources = (CLEAN_SUMMARY["sources"] as Json[]).filter(
        (source) => source["part"] !== part,
      );
      const payload = await posts({ files: { SUMMARY_FILE: { ...CLEAN_SUMMARY, sources } } });
      expectFailed(payload, [name], [`no ${name} result in the summary`]);
    });
  }

  it("shows an incomplete source's counts, and Trivy's no-tag source", async () => {
    const summary = {
      ...CLEAN_SUMMARY,
      sources: [
        {
          part: "trivy",
          name: "Trivy",
          scope: "published tags",
          complete: false,
          note: "no tag was scanned",
          counts: COUNTS,
        },
        ...(CLEAN_SUMMARY["sources"] as Json[]).filter((source) => source["part"] !== "trivy"),
      ],
    };
    const payload = await posts({ files: { SUMMARY_FILE: summary } });
    assert.equal(field(payload, "Trivy").body, "`published tags`: incomplete (no tag was scanned)");
    const partial = summaryWith("scout", { HIGH: 2 });
    const scout = (partial["sources"] as Json[]).find((source) => source["part"] === "scout");
    assert.ok(scout !== undefined);
    scout["complete"] = false;
    scout["note"] = "the gate report is not JSON";
    const alert = await posts({ files: { SUMMARY_FILE: partial } });
    assert.equal(field(alert, "Docker Scout").emoji, ":rotating_light:");
    assert.equal(
      field(alert, "Docker Scout").body,
      "`pdp-v2:latest`: 2 high, incomplete (the gate report is not JSON)",
    );
  });

  for (const [result, line] of [
    ["success", "The job passed but gave no count, so its result is unknown."],
    ["failure", "Did not complete, so the history was not fully scanned."],
    ["cancelled", "Cancelled, so the history was not fully scanned."],
    ["skipped", "Did not run, so the history was not scanned."],
  ] as const) {
    it(`alerts when gitleaks gave no count and its job's result is ${result}`, async () => {
      const payload = await posts({ env: { GITLEAKS_RESULT: result, GITLEAKS_FINDINGS: "" } });
      expectFailed(payload, ["gitleaks"], ["a gitleaks scan that did not complete"]);
      assert.equal(field(payload, "gitleaks").body, `${line} The run's log says why.`);
    });

    it(`alerts when TruffleHog gave no count and its job's result is ${result}`, async () => {
      const payload = await posts({ env: { TRUFFLEHOG_RESULT: result, TRUFFLEHOG_VERIFIED: "" } });
      expectFailed(payload, ["TruffleHog"], ["a TruffleHog scan that did not complete"]);
      assert.equal(field(payload, "TruffleHog").body, `${line} The run's log says why.`);
    });
  }

  it("alerts when the Dependabot queue was not counted", async () => {
    const payload = await posts({ env: { DEPENDABOT_OPEN: "", DEPENDABOT_OLDEST_DAYS: "" } });
    expectFailed(
      payload,
      ["Dependabot pull requests"],
      ["a Dependabot queue that was not counted"],
    );
  });
});

describe("the scan's message: the run failed", () => {
  const ABSENT = join(TESTDATA, "absent.json");
  const NOTHING_SCANNED: Record<string, string> = {
    DOWNLOAD_OUTCOME: "failure",
    SUMMARY_OUTCOME: "skipped",
    CODE_SCANNING_OUTCOME: "failure",
    SECRET_SCANNING_OUTCOME: "skipped",
    GITLEAKS_FINDINGS: "",
    TRUFFLEHOG_VERIFIED: "",
    TRUFFLEHOG_LOCATIONS_POST: "",
    DEPENDABOT_OPEN: "",
    DEPENDABOT_OLDEST_DAYS: "",
    WAIVERS_FILE: ABSENT,
  };
  for (const name of JOB_VARIABLES) {
    NOTHING_SCANNED[name] = "cancelled";
  }

  it("says the run failed, with its link, when no part produced a result", async () => {
    const payload = await posts({ env: NOTHING_SCANNED });
    const opening =
      ":rotating_light: Security alert: the security scan of permitio/PDP (main) failed";
    assert.equal(payload.blocks[0]?.type, "header");
    assert.equal(blockTexts(payload)[0], opening);
    assert.ok(payload.text.startsWith(`${opening}: a resolve-tags job that was cancelled; `));
    assert.ok(
      section(payload, `*<${RUN_URL}|The run> failed`).startsWith(
        `*<${RUN_URL}|The run> failed: no scan produced a result*, so this run says nothing ` +
          "about the images, the dependencies, the secrets or the code: ",
      ),
    );
    for (const name of PARTS) {
      assert.equal(field(payload, name).emoji, ":x:", name);
    }
  });

  it("says the run failed though the waiver check read its file", async () => {
    const waivers = join(TESTDATA, "clean", FILES.WAIVERS_FILE);
    const payload = await posts({ env: { ...NOTHING_SCANNED, WAIVERS_FILE: waivers } });
    assert.match(blockTexts(payload)[0] ?? "", / failed$/);
  });

  // The reports the download step fetches, beside the summary's.
  const REPORTS = ["CARGO_DENY_FILE", "ZIZMOR_FILE"] as const;

  /** The download passed, and only `kept` of the reports it fetches is there. */
  function downloadedOnly(kept: string): Record<string, string> {
    const env: Record<string, string> = { DOWNLOAD_OUTCOME: "success" };
    for (const name of REPORTS) {
      if (name !== kept) {
        env[name] = ABSENT;
      }
    }
    return env;
  }

  // One part that produced a result is enough for the alert not to say the run failed.
  const oneResult: [string, Record<string, string>][] = [
    ["a complete source in the summary", { ...downloadedOnly(""), SUMMARY_OUTCOME: "success" }],
    ["gitleaks' count", { GITLEAKS_FINDINGS: "0" }],
    [
      "TruffleHog's count from a job that passed",
      { TRUFFLEHOG_RESULT: "success", TRUFFLEHOG_VERIFIED: "0" },
    ],
    ["TruffleHog's verified secret", { TRUFFLEHOG_VERIFIED: "1" }],
    ...REPORTS.map((name): [string, Record<string, string>] => [
      `the report ${name} names`,
      downloadedOnly(name),
    ]),
    ["the open code scanning alerts", { CODE_SCANNING_OUTCOME: "success" }],
    ["the open secret scanning alerts", { SECRET_SCANNING_OUTCOME: "success" }],
  ];
  for (const [what, env] of oneResult) {
    it(`does not say the run failed when only ${what} is there`, async () => {
      const payload = await posts({ env: { ...NOTHING_SCANNED, ...env } });
      assert.equal(blockTexts(payload)[0], ":rotating_light: Security alert: permitio/PDP (main)");
    });
  }

  it("does not count TruffleHog's zero from a job that did not pass", async () => {
    const payload = await posts({
      env: { ...NOTHING_SCANNED, TRUFFLEHOG_RESULT: "failure", TRUFFLEHOG_VERIFIED: "0" },
    });
    assert.match(blockTexts(payload)[0] ?? "", / failed$/);
  });
});

describe("the scan's message: its layout", () => {
  it("shows each part as one field, in groups, at most 10 fields a section", async () => {
    const payload = await posts({ scenario: "alert" });
    const titles = payload.blocks.flatMap((block) =>
      block.type === "section" && "text" in block && /^\*[^*]+\*$/.test(block.text.text)
        ? [block.text.text]
        : [],
    );
    assert.deepEqual(titles, [
      "*Images*",
      "*Dependencies*",
      "*Secrets*",
      "*Code and workflows*",
      "*Waivers*",
    ]);
    const names = fieldTexts(payload).map((text) => /^:[a-z_]+: \*([^*]+)\*/.exec(text)?.[1]);
    assert.deepEqual(names, [...PARTS]);
    for (const block of payload.blocks) {
      if (block.type === "section" && "fields" in block) {
        assert.ok(block.fields.length <= 10, `${block.fields.length} fields in a section`);
      }
    }
    assert.equal(payload.blocks.at(-1)?.type, "context");
    assert.ok(payload.blocks.length <= 50);
  });

  it("lists ten findings, worst first, says how many more and links the run", async () => {
    const severities = ["LOW", "UNKNOWN", "HIGH", "MEDIUM", "CRITICAL"];
    const findings = Array.from({ length: 23 }, (_, index) =>
      finding(severities[index % severities.length] ?? "LOW", {
        id: `CVE-2026-${1000 + index}`,
        score: index % 4 === 0 ? null : index / 3,
      }),
    );
    const payload = await posts({
      files: { SUMMARY_FILE: summaryWith("trivy", { CRITICAL: 5 }, { findings }) },
    });
    const list = section(payload, "*23 findings*").split("\n");
    assert.equal(list[0], `*23 findings*, worst first (see <${RUN_URL}|the run> for every one)`);
    assert.equal(list.length, 12);
    assert.equal(list.at(-1), "…and 13 more.");
    const shown = list.slice(1, -1).map((line) => /^• \*([A-Z]+)( [\d.]+)?\*/.exec(line));
    const order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
    const ranks = shown.map((match) => order.indexOf(match?.[1] ?? ""));
    assert.deepEqual(ranks, [...ranks].sort((a, b) => a - b), "worst first");
    const critical = shown.filter((match) => match?.[1] === "CRITICAL");
    const scores = critical.map((match) => Number(match?.[2] ?? "-1"));
    assert.deepEqual(scores, [...scores].sort((a, b) => b - a), "highest score first");
  });

  it("does not link the run when every finding is listed", async () => {
    const findings = Array.from({ length: 10 }, () => finding("HIGH"));
    const payload = await posts({
      files: { SUMMARY_FILE: summaryWith("trivy", { HIGH: 10 }, { findings }) },
    });
    const list = section(payload, "*10 findings*").split("\n");
    assert.equal(list[0], "*10 findings*, worst first");
    assert.equal(list.length, 11);
  });

  it("words a finding with no score, link, package, title, remediation or source", async () => {
    const bare = finding("HIGH", {
      id: "CVE-2026-9",
      score: null,
      url: "",
      packages: [],
      title: "",
      remediation: "",
      sources: [],
    });
    const many = finding("HIGH", {
      id: "CVE-2026-8",
      score: 10,
      packages: ["a@1", "b@2", "c@3", "d@4", "e@5"],
      title: "Ends with a stop.",
      sources: ["Trivy latest", "Trivy 0.9.16", "Docker Scout latest", "pip-audit", "Dependabot"],
    });
    const payload = await posts({
      files: { SUMMARY_FILE: summaryWith("trivy", { HIGH: 2 }, { findings: [bare, many] }) },
    });
    const [, first, second] = section(payload, "*2 findings*").split("\n");
    assert.equal(
      first,
      "• *HIGH 10.0* <https://avd.aquasec.com/nvd/cve-2026-0001|CVE-2026-8> `a@1, b@2, c@3` " +
        "+2 more — Ends with a stop. a release rebuild picks it up. " +
        "_(Trivy latest, Trivy 0.9.16, Docker Scout latest, pip-audit, +1 more)_",
    );
    assert.equal(second, "• *HIGH* CVE-2026-9");
  });

  it("shows one line per Trivy tag, and how many more past eight", async () => {
    const tags = Array.from({ length: 11 }, (_, index) => ({
      part: "trivy",
      name: "Trivy",
      scope: `pdp-v2:0.9.${index}`,
      complete: true,
      note: "",
      counts: COUNTS,
    }));
    const sources = [
      ...tags,
      ...(CLEAN_SUMMARY["sources"] as Json[]).filter((source) => source["part"] !== "trivy"),
    ];
    const result = await scan({
      files: { SUMMARY_FILE: { ...CLEAN_SUMMARY, sources } },
      env: { GITLEAKS_FINDINGS: "1" },
    });
    assert.ok(result.payload !== undefined);
    const lines = field(result.payload, "Trivy").body.split("\n");
    assert.equal(lines.length, 9);
    assert.equal(lines[0], "`pdp-v2:0.9.0`: clean");
    assert.equal(lines.at(-1), "…and 3 more.");
  });

  it("lists the alerts that raise a level, five at most", async () => {
    const alerts = Array.from({ length: 7 }, (_, index) =>
      codeAlert("CodeQL", "high", `py/rule-${index}`),
    );
    const payload = await posts({ files: { CODE_SCANNING_FILE: { alerts } } });
    const lines = field(payload, "GitHub code scanning").body.split("\n");
    assert.equal(lines[0], "7 open alerts: 7 high.");
    assert.equal(lines.length, 7);
    assert.equal(lines.at(-1), "…and 2 more.");
  });

  it("keeps a field's list within Slack's 2000 characters a field", async () => {
    const alerts = Array.from({ length: 5 }, (_, index) => ({
      ...codeAlert("CodeQL", "high", `py/rule-${index}`),
      url: `https://github.com/permitio/PDP/security/code-scanning/${"9".repeat(440)}${index}`,
    }));
    const payload = await posts({ files: { CODE_SCANNING_FILE: { alerts } } });
    const text = fieldTexts(payload).find((entry) => entry.includes("*GitHub code scanning*"));
    assert.ok(text !== undefined && text.length <= 2000, `${text?.length} characters`);
    assert.equal(text.split("\n").at(-1), "…and 3 more.");
  });

  it("lists each accepted waiver with its expiry date and reason, ten at most", async () => {
    const waivers = Array.from({ length: 12 }, (_, index) =>
      index === 11
        ? {
            id: "RUSTSEC-2026-0001",
            where: ".cargo/audit.toml",
            expires: "2027-01-21",
            accepted: true,
            reason: "needs a feature nothing enables",
          }
        : trivyWaiver(`CVE-2026-${index}`, `2027-01-${String(index + 10)}`),
    );
    const payload = await posts({
      files: { WAIVERS_FILE: { ...CLEAN_WAIVERS, waivers } },
    });
    assert.equal(field(payload, "Waiver check").body, "12 waivers accepted.");
    const lines = section(payload, "*Accepted waivers*").split("\n");
    assert.equal(lines.length, 12);
    assert.equal(
      lines[1],
      "• `CVE-2026-0` until 2027-01-10, in `.trivyignore.yaml` — CVE-2026-0 is not reachable " +
        "from the PDP.",
    );
    assert.equal(lines.at(-1), "…and 2 more.");
  });

  it("cuts a long reason to fit its line", async () => {
    const reason = `Not reachable: ${"the PDP never calls it ".repeat(20)}`;
    const payload = await posts({
      files: {
        WAIVERS_FILE: {
          ...CLEAN_WAIVERS,
          waivers: [trivyWaiver("CVE-2026-1", "2027-06-30", { reason })],
        },
      },
    });
    const [, line] = section(payload, "*Accepted waivers*").split("\n");
    assert.ok(line !== undefined && line.length < 300, line);
    assert.ok(line.includes("— Not reachable: the PDP never calls it"), line);
    assert.ok(line.endsWith("…"), line);
  });

  it("lists only the waivers the waiver check accepts, whatever its problems say", async () => {
    // What check_waiver_parity.py --json writes for these waivers on 2026-12-15.
    const yamlFix =
      "Give it a `statement:` saying why the CVE does not affect the PDP and an " +
      "`expired_at: YYYY-MM-DD`.";
    const errors = [
      "CVE-2026-4 is waived in .trivyignore.yaml but missing from .docker/scout/pdp-v2.vex.json. " +
        "Add a matching statement with its `status`, `justification` and `impact_statement`.",
      "GHSA-aaaa-bbbb-cccc is named by both CVE-2026-5 and CVE-2026-6 in .trivyignore.yaml. " +
        "Keep it on the one entry it belongs to.",
      "CVE-2026-10 in .trivyignore.yaml expired on 2026-12-01. Re-check whether the fix is " +
        "reachable now, then push the date out or delete the waiver.",
      "CVE-2026-2 in .trivyignore.yaml has no expiry date: a waiver without them never gets " +
        `re-checked. ${yamlFix}`,
      "CVE-2026-3 in .trivyignore.yaml has no reason: a waiver without them never gets " +
        `re-checked. ${yamlFix}`,
    ];
    const unaccepted = { accepted: false };
    const payload = await posts({
      files: {
        WAIVERS_FILE: {
          waivers: [
            trivyWaiver("CVE-2026-10", "2026-12-01", unaccepted),
            trivyWaiver("CVE-2026-3", "2027-06-30", { ...unaccepted, reason: "" }),
            trivyWaiver("CVE-2026-4", "2027-07-31", unaccepted),
            trivyWaiver("CVE-2026-5", "2027-07-31", unaccepted),
            trivyWaiver("CVE-2026-6", "2027-07-31", unaccepted),
            trivyWaiver("CVE-2026-1", "2027-08-31"),
            {
              id: "RUSTSEC-2026-0001",
              where: ".cargo/audit.toml",
              expires: "2027-09-30",
              accepted: true,
              reason: "needs a feature nothing enables",
            },
            trivyWaiver("CVE-2026-2", null, unaccepted),
          ],
          errors,
          expiring: [],
          warn_days: 30,
        },
      },
    });
    assert.equal(
      field(payload, "Waiver check").body,
      "2 waivers accepted.\n5 problems, listed below.",
    );
    const toFix = section(payload, "*Waivers to fix or renew*").split("\n").slice(1);
    assert.deepEqual(
      toFix.map((line) => line.split(" ").slice(0, 2).join(" ")),
      [
        ":x: CVE-2026-4",
        ":x: GHSA-aaaa-bbbb-cccc",
        ":x: CVE-2026-10",
        ":x: CVE-2026-2",
        ":x: CVE-2026-3",
      ],
    );
    // CVE-2026-5 and CVE-2026-6 are not accepted though no problem starts with their ids, and
    // the problem with CVE-2026-10 says nothing of CVE-2026-1.
    assert.equal(
      section(payload, "*Accepted waivers*"),
      "*Accepted waivers*\n" +
        "• `CVE-2026-1` until 2027-08-31, in `.trivyignore.yaml` — CVE-2026-1 is not " +
        "reachable from the PDP.\n" +
        "• `RUSTSEC-2026-0001` until 2027-09-30, in `.cargo/audit.toml` — needs a feature " +
        "nothing enables",
    );
    assert.ok(payload.text.includes("; 2 accepted waivers"), payload.text);
  });

  it("accepts no waiver when every one has a problem", async () => {
    const payload = await posts({
      files: {
        WAIVERS_FILE: {
          ...CLEAN_WAIVERS,
          waivers: [trivyWaiver("CVE-2026-1", null, { accepted: false })],
          errors: ["CVE-2026-1 in .trivyignore.yaml has no expiry date"],
        },
      },
    });
    assert.equal(
      field(payload, "Waiver check").body,
      "No waiver accepted.\n1 problem, listed below.",
    );
    assert.ok(!blockTexts(payload).some((text) => text.startsWith("*Accepted waivers*")));
    assert.ok(!payload.text.includes("accepted waiver"), payload.text);
  });

  it("says how many waivers expire soon when every accepted one does", async () => {
    const expiring = (id: string, days: number) => ({
      id,
      where: ".trivyignore.yaml",
      expires: "2027-01-02",
      days,
    });
    const payload = await posts({
      files: {
        WAIVERS_FILE: {
          ...CLEAN_WAIVERS,
          waivers: ["CVE-2026-1", "CVE-2026-2"].map((id) => trivyWaiver(id, "2027-01-02")),
          expiring: ["CVE-2026-1", "CVE-2026-2"].map((id) => expiring(id, 18)),
        },
      },
    });
    assert.equal(field(payload, "Waiver check").body, "2 waivers expiring within 30 days.");
    assert.ok(!blockTexts(payload).some((text) => text.startsWith("*Accepted waivers*")));
    assert.equal(payload.text, `${NOTICE_TEXT}2 waivers expiring within 30 days.`);
  });

  it("lists no accepted waiver when there is none", async () => {
    const payload = await posts({ scenario: "alert", files: { WAIVERS_FILE: CLEAN_WAIVERS } });
    assert.equal(field(payload, "Waiver check").body, "No waiver.");
    assert.ok(!blockTexts(payload).some((text) => text.startsWith("*Accepted waivers*")));
  });

  it("says when an expiring waiver expires today", async () => {
    const payload = await posts({
      files: {
        WAIVERS_FILE: {
          ...CLEAN_WAIVERS,
          expiring: [{ id: "CVE-1", where: ".trivyignore.yaml", expires: "2026-12-15", days: 0 }],
        },
      },
    });
    assert.ok(
      section(payload, "*Waivers to fix or renew*").endsWith(
        "• `CVE-1` in `.trivyignore.yaml` expires 2026-12-15, today",
      ),
    );
  });

  it("never says the scan runs once a week: it runs every 3 days", async () => {
    const runs: Run[] = [
      { scenario: "alert" },
      { scenario: "notice" },
      { env: { DOWNLOAD_OUTCOME: "failure", GITLEAKS_FINDINGS: "", TRUFFLEHOG_VERIFIED: "" } },
      { env: { PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL: "" } },
      {},
    ];
    for (const run of runs) {
      const result = await scan(run);
      const said = JSON.stringify([result.payload ?? null, result.lines]);
      assert.doesNotMatch(said, /week/i);
    }
  });
});

describe("the scan's message: untrusted text", () => {
  // Text that tries to ping, link, format itself and break the line it is on.
  const HOSTILE =
    "<!channel> @here &amp; *bold* _it_ ~s~ `code` |pipe| <https://evil.example|click> " +
    "<javascript:alert(1)|run> ‮rtl​\nnext line";
  const hostile = (what: string) => `MARK-${what} ${HOSTILE}`;
  const URLS = [
    "https://evil.example/a|b?x=1&y=2#@here",
    "javascript:alert(1)",
    "http://plain.example/advisory",
    "https://user:secret@evil.example/",
    `https://evil.example/${"a".repeat(600)}`,
    "not a url",
  ];
  const url = (index: number) => URLS[index % URLS.length] ?? "";

  const summary = {
    sources: (CLEAN_SUMMARY["sources"] as Json[]).map((source, index) => ({
      ...source,
      name: hostile(`name${index}`),
      scope: hostile(`scope${index}`),
      note: hostile(`note${index}`),
      complete: index !== 1,
    })),
    findings: URLS.map((_, index) => ({
      id: hostile(`id${index}`),
      severity: "HIGH",
      score: 7.5,
      title: hostile(`title${index}`),
      url: url(index),
      remediation: hostile(`remediation${index}`),
      packages: [hostile(`package${index}`), "@channel"],
      sources: [hostile(`source${index}`)],
    })),
    cargo_warnings: 0,
    dependabot_waived: 0,
  };
  const waivers = {
    waivers: [
      {
        id: hostile("waiver"),
        where: hostile("where"),
        expires: hostile("wexpires"),
        accepted: true,
        reason: hostile("reason"),
      },
    ],
    errors: [hostile("error")],
    expiring: [
      { id: hostile("expiring"), where: hostile("ewhere"), expires: hostile("date"), days: 3 },
    ],
    warn_days: 30,
  };
  const codeScanning = {
    alerts: URLS.map((_, index) => ({
      tool: hostile(`tool${index}`),
      severity: "critical",
      rule: hostile(`rule${index}`),
      url: url(index),
    })),
  };
  const secretScanning = {
    alerts: URLS.map((_, index) => ({
      type: hostile(`type${index}`),
      validity: "active",
      url: url(index),
    })),
  };
  const zizmor = {
    findings: URLS.map((_, index) => ({
      audit: hostile(`audit${index}`),
      severity: "High",
      confidence: "High",
      url: url(index),
    })),
  };

  it("shows every scanner's text as written, never pinging, linking or formatting", async () => {
    const payload = await posts({
      env: { GITHUB_REF_NAME: hostile("branch") },
      files: {
        SUMMARY_FILE: summary,
        WAIVERS_FILE: waivers,
        CODE_SCANNING_FILE: codeScanning,
        SECRET_SCANNING_FILE: secretScanning,
        ZIZMOR_FILE: zizmor,
      },
    });
    const texts = [payload.text, ...blockTexts(payload).slice(1)];
    const all = texts.join("\n");
    // Every scanner string the message shows is there, so each went through an escape.
    for (const mark of [
      "name3",
      "scope0",
      "scope1",
      "note1",
      "id0",
      "title0",
      "remediation0",
      "package0",
      "source0",
      "waiver",
      "where",
      "wexpires",
      "reason",
      "error",
      "expiring",
      "ewhere",
      "date",
      "tool0",
      "rule0",
      "type0",
      "audit0",
      "branch",
    ]) {
      assert.ok(all.includes(`MARK-${mark}`), `MARK-${mark} is not shown`);
    }
    for (const text of texts) {
      assert.doesNotMatch(text, /<!channel>|<!here>/);
      assert.doesNotMatch(text, /@(channel|here|everyone)/i);
      // Slack does not format a code span's text, so only the text outside one could.
      const outsideCode = text.replaceAll(/`[^`]*`/g, "");
      assert.doesNotMatch(outsideCode, /`|\*bold\*|_it_|~s~/);
      assert.doesNotMatch(text, /‮|​(?!channel|here|everyone)/);
      for (const [, inside] of text.matchAll(/<([^<>]*)>/g)) {
        assert.match(inside ?? "", /^https:\/\/[^\s|]+\|[^|]/, `a link to ${inside}`);
        assert.doesNotMatch(inside ?? "", /^https:\/\/(user|[^/]*@)/);
      }
    }
    assert.ok(all.includes("&lt;https://evil.example|click&gt;"));
    assert.ok(all.includes("&lt;javascript:alert(1)|run&gt;"));
    assert.ok(all.includes("<https://evil.example/a%7Cb?x=1&amp;y=2#%40here|MARK-id0"));
    assert.ok(!all.includes("<javascript:") && !all.includes("<http://"));
    for (const line of texts.flatMap((text) => text.split("\n"))) {
      if (line.includes("next line")) {
        assert.match(line, /MARK-/, "a scanner's line break started a line of its own");
      }
    }
  });

  it("keeps a long branch name and many long findings within Slack's limits", async () => {
    const findings = Array.from({ length: 40 }, (_, index) => ({
      ...summary.findings[index % summary.findings.length],
      id: `CVE-2026-${index} ${"x".repeat(200)}`,
    }));
    const payload = await posts({
      env: { GITHUB_REF_NAME: `feature/${"a-very-long-branch-name-".repeat(9)}${HOSTILE}` },
      files: { SUMMARY_FILE: { ...summary, findings }, WAIVERS_FILE: waivers },
    });
    const list = section(payload, "*40 findings*").split("\n");
    assert.ok(list.length <= 12);
    assert.match(list.at(-1) ?? "", /^…and \d+ more\.$/);
  });
});

describe("the step", () => {
  it("posts the alert to PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL alone", async () => {
    const result = await scan({
      scenario: "alert",
      env: { PERMITIO_RND_SLACK_WEBHOOK_URL: "https://hooks.slack.com/services/T0/B0/other" },
    });
    assert.equal(result.status, 0);
    assert.equal(result.calls, 1);
    assert.equal(result.url, WEBHOOK);
    assert.deepEqual(result.lines, ["Posted the security scan's alert to Slack."]);
  });

  it("logs the notice it posted", async () => {
    const result = await scan({ scenario: "notice" });
    assert.deepEqual(result.lines, ["Posted the security scan's notice to Slack."]);
  });

  it("fails without a webhook on a run of the upstream repository", async () => {
    const result = await scan({
      scenario: "alert",
      env: { PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL: "" },
    });
    assert.equal(result.status, 1);
    assert.equal(result.calls, 0);
    assert.match(
      result.lines[0] ?? "",
      /^::error title=Slack not configured::PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL is not set/,
    );
  });

  it("skips the post with a notice without a webhook on a fork", async () => {
    const result = await scan({
      scenario: "alert",
      env: { GITHUB_REPOSITORY: "someone/PDP", PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL: "" },
    });
    assert.equal(result.status, 0);
    assert.equal(result.calls, 0);
    assert.match(
      result.lines[0] ?? "",
      /^::notice title=Slack not configured::PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL is not set/,
    );
  });

  it("fails when Slack refuses the post", async () => {
    const result = await scan({
      scenario: "alert",
      answers: [new Response("invalid_token", { status: 403 })],
    });
    assert.equal(result.status, 1);
    assert.match(result.lines[0] ?? "", /^::error title=Slack post failed::Slack answered 403/);
  });

  it("fails when Slack cannot be reached, after three attempts", async () => {
    const result = await scan({ scenario: "alert", answers: [new TypeError("fetch failed")] });
    assert.equal(result.status, 1);
    assert.equal(result.calls, 3);
    assert.match(result.lines[0] ?? "", /^::error title=Slack post failed::/);
  });

  // This repository's Actions logs are public: what the scan found goes to Slack alone,
  // whatever happens to the post.
  const FOUND: Run = {
    scenario: "alert",
    env: {
      GITLEAKS_FINDINGS: "4817",
      TRUFFLEHOG_RESULT: "failure",
      TRUFFLEHOG_VERIFIED: "3929",
      TRUFFLEHOG_LOCATIONS_POST: "failure",
    },
    files: {
      SECRET_SCANNING_FILE: {
        alerts: [
          {
            type: "MARK-TYPE Token",
            validity: "active",
            url: "https://github.com/permitio/PDP/security/secret-scanning/7777",
          },
          {
            type: "MARK-TYPE Key",
            validity: "inactive",
            url: "https://github.com/permitio/PDP/security/secret-scanning/7778",
          },
        ],
      },
    },
  };
  // Counts, secret types, validity, links and finding ids, from the alert run and FOUND.
  const FOUND_DETAILS = [
    ...["4817", "3929", "MARK-TYPE", "active", "https://", "secret-scanning", "777"],
    ...["CVE-", "GHSA-", "py/path-injection", "known-vulnerable-actions"],
  ];
  const outcomes: [string, Run, number][] = [
    ["it posts the alert", {}, 0],
    ["Slack refuses the post", { answers: [new Response("no_service", { status: 404 })] }, 1],
    ["Slack cannot be reached", { answers: [new TypeError("fetch failed")] }, 1],
    ["the webhook is not set", { env: { PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL: "" } }, 1],
    [
      "the webhook is not set on a fork",
      { env: { GITHUB_REPOSITORY: "someone/PDP", PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL: "" } },
      0,
    ],
    ["an input is invalid", { env: { DEPENDABOT_OPEN: "many" } }, 2],
  ];
  for (const [when, change, status] of outcomes) {
    it(`logs nothing the scan found when ${when}`, async () => {
      const result = await scan({ ...FOUND, ...change, env: { ...FOUND.env, ...change.env } });
      assert.equal(result.status, status, result.lines.join("\n"));
      const logged = result.lines.join("\n");
      assert.ok(logged !== "", "nothing was logged");
      for (const detail of FOUND_DETAILS) {
        assert.ok(!logged.includes(detail), `${detail} is in the log: ${logged}`);
      }
    });
  }

  it("posts what it keeps out of the log to Slack", async () => {
    const posted = JSON.stringify(await posts(FOUND));
    for (const detail of [
      ...["4817", "3929", "MARK-TYPE", "1 active", "secret-scanning", "CVE-", "GHSA-"],
      ...["py/path-injection", "known-vulnerable-actions"],
    ]) {
      assert.ok(posted.includes(detail), detail);
    }
  });

  const invalid: [string, string][] = [
    ["SLACK_NOTICE", "daily"],
    ["SLACK_NOTICE", ""],
    ...[...JOB_VARIABLES, ...STEP_VARIABLES].map((name): [string, string] => [name, "neutral"]),
    ...[...JOB_VARIABLES, ...STEP_VARIABLES].map((name): [string, string] => [name, ""]),
    ...FILE_VARIABLES.map((name): [string, string] => [name, ""]),
    ["GITLEAKS_FINDINGS", "three"],
    ["TRUFFLEHOG_VERIFIED", "-1"],
    ["TRUFFLEHOG_LOCATIONS_POST", "maybe"],
    ["DEPENDABOT_OPEN", "1.5"],
    ["DEPENDABOT_OLDEST_DAYS", "old"],
    ["GITHUB_SHA", "main"],
  ];
  for (const [name, value] of invalid) {
    it(`exits 2 on ${name}=${JSON.stringify(value)}`, async () => {
      const result = await scan({ scenario: "alert", env: { [name]: value } });
      assert.equal(result.status, 2);
      assert.equal(result.calls, 0);
      assert.match(result.lines[0] ?? "", /^::error title=Slack message not built::/);
    });
  }
});

describe("where the verified secrets are", () => {
  async function locations(content: string): Promise<string> {
    const dir = await mkdtemp(join(tmpdir(), "security-slack-"));
    const path = join(dir, "locations.txt");
    await writeFile(path, content);
    return path;
  }
  const SECRETS_ENV = {
    ...RUNNER_ENV,
    GITHUB_EVENT_NAME: "schedule",
    SLACK_NOTICE: "verified-secrets",
    PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL: WEBHOOK,
  };

  it("posts where each secret is, its file name escaped", async () => {
    const path = await locations(
      "• Github: tests/<!channel>`x`.py, line 7, commit fedcba987654\n\n" +
        "• Stripe: docs/example.md, line 2, commit 0123456789ab\n",
    );
    const { io, recorded } = recordingIo({ ...SECRETS_ENV, LOCATIONS_FILE: path });
    assert.equal(await main(io), 0);
    const [payload] = posted(recorded);
    assert.ok(payload !== undefined);
    assert.deepEqual(validatePayload(payload), payload);
    assert.equal(
      payload.text,
      ":rotating_light: Security alert: TruffleHog verified 2 secrets that still work in " +
        "permitio/PDP (main). Revoke each one where it was issued.",
    );
    assert.equal(
      blockTexts(payload)[2],
      "• `Github: tests/&lt;!channel&gt;’x’.py, line 7, commit fedcba987654`\n" +
        "• `Stripe: docs/example.md, line 2, commit 0123456789ab`",
    );
    assert.deepEqual(recorded.lines, ["Posted where the verified secrets are to Slack."]);
  });

  it("posts nothing when the scan wrote no location", async () => {
    for (const path of [join(TESTDATA, "absent.txt"), await locations("\n\n")]) {
      const { io, recorded } = recordingIo({ ...SECRETS_ENV, LOCATIONS_FILE: path });
      assert.equal(await main(io), 0);
      assert.equal(recorded.calls.length, 0);
    }
  });

  it("fails without a webhook on a run of the upstream repository", async () => {
    const path = await locations("• Github: a.py, line 1, commit 0123456789ab\n");
    const { io, recorded } = recordingIo({
      ...SECRETS_ENV,
      PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL: "",
      LOCATIONS_FILE: path,
    });
    assert.equal(await main(io), 1);
    assert.equal(recorded.calls.length, 0);
  });

  it("exits 2 when LOCATIONS_FILE is not set", async () => {
    const { io, recorded } = recordingIo(SECRETS_ENV);
    assert.equal(await main(io), 2);
    assert.equal(recorded.calls.length, 0);
  });
});
