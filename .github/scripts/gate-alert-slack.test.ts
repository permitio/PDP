// Tests for gate-alert-slack.ts: `node --test .github/scripts/gate-alert-slack.test.ts`.
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  buildGateAlertPayload,
  main,
  parseGates,
  readGateRun,
  readImageScan,
} from "./gate-alert-slack.ts";
import { type Block, InputError, type SlackPayload, validatePayload } from "./slack.ts";
import { posted, recordingIo, RUNNER_ENV, WEBHOOK } from "./slack-testing.ts";

const RUN_LINK = "<https://github.com/permitio/PDP/actions/runs/42|View the run>";
const COMMIT_LINK =
  "<https://github.com/permitio/PDP/commit/0123456789abcdef0123456789abcdef01234567|0123456>";

function gates(results: Readonly<Record<string, string>>): string {
  return JSON.stringify(
    Object.fromEntries(
      Object.entries(results).map(([name, result]) => [name, { result, outputs: {} }]),
    ),
  );
}

const PUSH = {
  ...RUNNER_ENV,
  GITHUB_EVENT_NAME: "push",
  PERMITIO_RND_SLACK_WEBHOOK_URL: WEBHOOK,
};

const CI = {
  ...PUSH,
  GATE_ALERT: "ci",
  GATES: gates({
    changes: "success",
    pytests: "failure",
    "rust-ci": "success",
    helm_test: "skipped",
  }),
};

const IMAGE_GATE = {
  ...PUSH,
  GATE_ALERT: "image-gate",
  GATES: gates({ "docker-scout": "failure" }),
  SCOUT_PARSE_OK: "true",
  SCOUT_CRITICAL: "2",
  SCOUT_HIGH: "3",
  SCOUT_TOTAL: "41",
  IMAGE_CONTENTS: "success",
};

const HARDENING = {
  ...PUSH,
  GATE_ALERT: "workflow-hardening",
  GATES: gates({ "workflow-hardening": "failure" }),
};

function blockTexts(payload: SlackPayload): string[] {
  return payload.blocks.flatMap((block: Block) => {
    switch (block.type) {
      case "header":
        return [block.text.text];
      case "context":
        return block.elements.map((element) => element.text);
      case "section":
        return "fields" in block ? block.fields.map((field) => field.text) : [block.text.text];
    }
  });
}

function build(env: Readonly<Record<string, string>>): SlackPayload {
  const payload = buildGateAlertPayload(readGateRun(env));
  assert.ok(payload !== null, "no alert");
  assert.deepEqual(validatePayload(payload), payload);
  return payload;
}

describe("parseGates", () => {
  it("reads each job of toJSON(needs) with its result, in its order", () => {
    const raw = JSON.stringify({
      pytests: { result: "failure", outputs: {} },
      changes: { result: "success", outputs: { charts: "false" } },
    });
    assert.deepEqual(parseGates(raw), [
      { name: "pytests", result: "failure" },
      { name: "changes", result: "success" },
    ]);
  });

  for (const [what, raw] of [
    ["text that is not JSON", "pytests failed"],
    ["a list", '[{"result": "failure"}]'],
    ["null", "null"],
    ["no job", "{}"],
    ["a job with no result", '{"pytests": {"outputs": {}}}'],
    ["a job that is not an object", '{"pytests": "failure"}'],
    ["a result GitHub does not set", '{"pytests": {"result": "neutral"}}'],
  ] as const) {
    it(`refuses ${what}`, () => {
      assert.throws(() => parseGates(raw), InputError);
    });
  }
});

describe("readImageScan", () => {
  it("reads the counts when docker-scout read its report", () => {
    assert.deepEqual(readImageScan(IMAGE_GATE), {
      counts: { critical: 2, high: 3, total: 41 },
      contentsFailed: false,
    });
  });

  for (const parsed of ["false", ""]) {
    it(`has no counts when SCOUT_PARSE_OK is ${JSON.stringify(parsed)}, whatever they say`, () => {
      const scan = readImageScan({ ...IMAGE_GATE, SCOUT_PARSE_OK: parsed, SCOUT_CRITICAL: "" });
      assert.equal(scan.counts, null);
    });
  }

  it("says the contents check failed only when it did", () => {
    assert.equal(readImageScan({ ...IMAGE_GATE, IMAGE_CONTENTS: "failure" }).contentsFailed, true);
    for (const outcome of ["success", "cancelled", "skipped", ""]) {
      assert.equal(readImageScan({ ...IMAGE_GATE, IMAGE_CONTENTS: outcome }).contentsFailed, false);
    }
  });

  for (const [name, value] of [
    ["SCOUT_PARSE_OK", "yes"],
    ["SCOUT_CRITICAL", ""],
    ["SCOUT_HIGH", "-1"],
    ["SCOUT_TOTAL", "4 "],
    ["IMAGE_CONTENTS", "neutral"],
  ] as const) {
    it(`refuses ${name}=${JSON.stringify(value)}`, () => {
      assert.throws(() => readImageScan({ ...IMAGE_GATE, [name]: value }), InputError);
    });
  }
});

describe("readGateRun", () => {
  for (const alert of ["", "image", "CI"]) {
    it(`refuses GATE_ALERT=${JSON.stringify(alert)}`, () => {
      assert.throws(() => readGateRun({ ...CI, GATE_ALERT: alert }), /GATE_ALERT is not one of/);
    });
  }

  it("refuses a run with no GATES", () => {
    assert.throws(() => readGateRun({ ...CI, GATES: "" }), /GATES is not set/);
  });

  it("refuses an image gate alert whose GATES has no docker-scout", () => {
    assert.throws(
      () => readGateRun({ ...IMAGE_GATE, GATES: gates({ pytests: "failure" }) }),
      /GATES has no docker-scout job/,
    );
  });

  it("refuses a Workflow Hardening alert whose GATES has no workflow-hardening", () => {
    assert.throws(
      () => readGateRun({ ...HARDENING, GATES: gates({ zizmor: "failure" }) }),
      /GATES has no workflow-hardening job/,
    );
  });

  it("reads docker-scout's report only for the image gate", () => {
    assert.equal(readGateRun({ ...CI, SCOUT_PARSE_OK: "yes" }).scan, null);
  });
});

describe("the CI alert", () => {
  it("names the gate that failed, and ends with the branch, the commit and the run", () => {
    const payload = build(CI);
    assert.equal(
      payload.text,
      ":rotating_light: CI failed on main in permitio/PDP: `pytests` failed.",
    );
    assert.deepEqual(payload.blocks, [
      {
        type: "header",
        text: { type: "plain_text", text: ":rotating_light: CI failed on main", emoji: true },
      },
      { type: "section", text: { type: "mrkdwn", text: "*permitio/PDP*: `pytests` failed." } },
      {
        type: "context",
        elements: [
          { type: "mrkdwn", text: `Branch \`main\` · Commit ${COMMIT_LINK} · ${RUN_LINK}` },
        ],
      },
    ]);
  });

  it("names every gate that failed or was cancelled, and what a cancel can mean", () => {
    const payload = build({
      ...CI,
      GATES: gates({
        pytests: "failure",
        "rust-ci": "cancelled",
        "pdp-tester": "skipped",
        "cargo-deny": "failure",
      }),
    });
    assert.equal(
      payload.text,
      ":rotating_light: CI failed on main in permitio/PDP: `pytests` failed; `rust-ci` was " +
        "cancelled; `cargo-deny` failed.",
    );
    assert.equal(blockTexts(payload)[0], ":rotating_light: CI failed on main");
    assert.ok(
      blockTexts(payload).includes(
        "*permitio/PDP*: `pytests` failed; `rust-ci` was cancelled; `cargo-deny` failed. A " +
          "job that hits its time limit ends cancelled.",
      ),
    );
  });

  it("says CI was cancelled, not failed, when every gate it names was cancelled", () => {
    const payload = build({
      ...CI,
      GATES: gates({
        changes: "success",
        pytests: "cancelled",
        "rust-ci": "cancelled",
        helm_test: "skipped",
      }),
    });
    assert.equal(
      payload.text,
      ":rotating_light: CI was cancelled on main in permitio/PDP: `pytests` was cancelled; " +
        "`rust-ci` was cancelled.",
    );
    assert.deepEqual(blockTexts(payload).slice(0, 2), [
      ":rotating_light: CI was cancelled on main",
      "*permitio/PDP*: `pytests` was cancelled; `rust-ci` was cancelled. A job that hits its " +
        "time limit ends cancelled.",
    ]);
  });

  it("is not built when every gate passed or did not run", () => {
    const run = readGateRun({ ...CI, GATES: gates({ pytests: "success", helm_test: "skipped" }) });
    assert.equal(buildGateAlertPayload(run), null);
  });
});

describe("the image gate's alert", () => {
  it("gives the unwaived findings and how to fix or waive them", () => {
    const payload = build(IMAGE_GATE);
    assert.equal(
      payload.text,
      ":rotating_light: Image gate failed on main in permitio/PDP: `docker-scout` failed.",
    );
    assert.deepEqual(blockTexts(payload).slice(0, 4), [
      ":rotating_light: Image gate failed on main",
      "*permitio/PDP*: `docker-scout` failed.",
      "*2 CRITICAL and 3 HIGH* unwaived findings in `permitio/pdp-v2:next` (41 findings in " +
        "the report).",
      "*Fix*: upgrade the package, or, only with a written reachability argument, waive the " +
        "CVE in both `.trivyignore.yaml` and `.docker/scout/pdp-v2.vex.json`. " +
        "`docs/image-vulnerability-management.md` says how.",
    ]);
  });

  it("says one finding in the singular, and how to fix it", () => {
    const payload = build({
      ...IMAGE_GATE,
      SCOUT_CRITICAL: "0",
      SCOUT_HIGH: "1",
      SCOUT_TOTAL: "1",
    });
    const texts = blockTexts(payload);
    assert.equal(
      texts[2],
      "*0 CRITICAL and 1 HIGH* unwaived finding in `permitio/pdp-v2:next` (1 finding in the " +
        "report).",
    );
    assert.ok(texts[3]?.startsWith("*Fix*"), texts[3]);
  });

  it("says a scan that did not complete is not a clean image, with no fix to suggest", () => {
    const payload = build({
      ...IMAGE_GATE,
      GATES: gates({ "docker-scout": "cancelled" }),
      SCOUT_PARSE_OK: "",
      SCOUT_CRITICAL: "",
      SCOUT_HIGH: "",
      SCOUT_TOTAL: "",
      IMAGE_CONTENTS: "",
    });
    const texts = blockTexts(payload);
    assert.equal(
      texts[1],
      "*permitio/PDP*: `docker-scout` was cancelled. A job that hits its time limit ends " +
        "cancelled.",
    );
    assert.equal(
      texts[2],
      "*The image scan did not complete*: its report was not produced or could not be read. " +
        "That is not a clean image; the run's log says which scanner stopped.",
    );
    assert.ok(!texts.some((text) => text.startsWith("*Fix*")), texts.join("\n"));
  });

  it("says the image gate was cancelled, not failed, when docker-scout was cancelled", () => {
    const payload = build({
      ...IMAGE_GATE,
      GATES: gates({ "docker-scout": "cancelled" }),
      SCOUT_PARSE_OK: "",
      SCOUT_CRITICAL: "",
      SCOUT_HIGH: "",
      SCOUT_TOTAL: "",
      IMAGE_CONTENTS: "",
    });
    assert.equal(
      payload.text,
      ":rotating_light: Image gate was cancelled on main in permitio/PDP: `docker-scout` was " +
        "cancelled.",
    );
    assert.equal(blockTexts(payload)[0], ":rotating_light: Image gate was cancelled on main");
  });

  it("says the image contents check failed, beside a clean scan", () => {
    const payload = build({
      ...IMAGE_GATE,
      SCOUT_CRITICAL: "0",
      SCOUT_HIGH: "0",
      SCOUT_TOTAL: "7",
      IMAGE_CONTENTS: "failure",
    });
    const texts = blockTexts(payload);
    assert.equal(
      texts[2],
      "No unwaived CRITICAL or HIGH finding in `permitio/pdp-v2:next` (7 findings in the " +
        "report).\n:x: *The image contents check failed*: the image ships a path outside its " +
        "allowlist under `/app` or `/config`, or lacks one it needs.",
    );
    assert.ok(!texts.some((text) => text.startsWith("*Fix*")), texts.join("\n"));
  });

  it("says the contents check failed beside findings, and still says how to fix them", () => {
    const texts = blockTexts(build({ ...IMAGE_GATE, IMAGE_CONTENTS: "failure" }));
    assert.ok(texts[2]?.includes("\n:x: *The image contents check failed*"), texts[2]);
    assert.ok(texts[3]?.startsWith("*Fix*"), texts[3]);
  });

  it("points to the log when the scan was clean and the contents check passed", () => {
    const payload = build({ ...IMAGE_GATE, SCOUT_CRITICAL: "0", SCOUT_HIGH: "0" });
    assert.equal(
      blockTexts(payload)[2],
      "No unwaived CRITICAL or HIGH finding in `permitio/pdp-v2:next` (41 findings in the " +
        "report).\nThe run's log says which step stopped the gate.",
    );
  });
});

describe("the Workflow Hardening alert", () => {
  it("says actionlint or zizmor found a problem", () => {
    const payload = build(HARDENING);
    assert.equal(
      payload.text,
      ":rotating_light: Workflow Hardening failed on main in permitio/PDP: " +
        "`workflow-hardening` failed.",
    );
    assert.deepEqual(blockTexts(payload).slice(0, 3), [
      ":rotating_light: Workflow Hardening failed on main",
      "*permitio/PDP*: `workflow-hardening` failed.",
      "actionlint or zizmor found a problem in a workflow, or could not run. The run's log " +
        "has the findings.",
    ]);
  });

  it("says the check was cancelled, not failed, when it was cancelled", () => {
    const payload = build({ ...HARDENING, GATES: gates({ "workflow-hardening": "cancelled" }) });
    assert.equal(
      payload.text,
      ":rotating_light: Workflow Hardening was cancelled on main in permitio/PDP: " +
        "`workflow-hardening` was cancelled.",
    );
    assert.deepEqual(blockTexts(payload).slice(0, 2), [
      ":rotating_light: Workflow Hardening was cancelled on main",
      "*permitio/PDP*: `workflow-hardening` was cancelled. A job that hits its time limit " +
        "ends cancelled.",
    ]);
  });
});

// A branch name that tries to ping, link, format and break a line.
const HOSTILE_BRANCH =
  "<!channel> @here <https://evil.example|click> `code` *bold* _it_ ~s~\nnext line";
// What escapeMrkdwn makes of it: entities for `&`, `<` and `>`, a zero-width space after the
// `@`, lookalikes for the formatting characters, and one line.
const BRANCH_TEXT =
  "&lt;!channel&gt; @\u200Bhere &lt;https://evil.example|click&gt; \u2019code\u2019 " +
  "\u2217bold\u2217 \uFF3Fit\uFF3F \uFF5Es\uFF5E next line";
// What codeSpan makes of it: the same, but a code span shows `*`, `_` and `~` as they are.
const BRANCH_CODE =
  "`&lt;!channel&gt; @\u200Bhere &lt;https://evil.example|click&gt; \u2019code\u2019 " +
  "*bold* _it_ ~s~ next line`";

describe("a hostile branch name", () => {
  for (const [env, title, gate] of [
    [CI, "CI", "pytests"],
    [IMAGE_GATE, "Image gate", "docker-scout"],
    [HARDENING, "Workflow Hardening", "workflow-hardening"],
  ] as const) {
    it(`${env.GATE_ALERT}: can neither ping, link nor format, in any text`, () => {
      const payload = build({ ...env, GITHUB_REF_NAME: HOSTILE_BRANCH });
      assert.equal(
        payload.text,
        `:rotating_light: ${title} failed on ${BRANCH_TEXT} in permitio/PDP: \`${gate}\` failed.`,
      );
      assert.equal(
        blockTexts(payload).at(-1),
        `Branch ${BRANCH_CODE} · Commit ${COMMIT_LINK} · ${RUN_LINK}`,
      );
      // The header is plain text, which Slack shows as it is: it neither pings nor links.
      assert.equal(
        blockTexts(payload)[0],
        `:rotating_light: ${title} failed on <!channel> @here <https://evil.example|click> ` +
          "`code` *bold* _it_ ~s~ next line",
      );
    });
  }
});

describe("main", () => {
  it("posts to PERMITIO_RND_SLACK_WEBHOOK_URL, never to the security channel", async () => {
    const { io, recorded } = recordingIo({
      ...CI,
      PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL:
        "https://hooks.slack.com/services/T000/B000/security",
    });
    assert.equal(await main(io), 0);
    assert.deepEqual(
      recorded.calls.map((call) => call.url),
      [WEBHOOK],
    );
    assert.equal(posted(recorded)[0]?.text, build(CI).text);
    assert.deepEqual(recorded.lines, ["Posted the CI alert to Slack."]);
  });

  for (const [env, what] of [
    [IMAGE_GATE, "the image gate's alert"],
    [HARDENING, "the Workflow Hardening alert"],
  ] as const) {
    it(`posts ${what}`, async () => {
      const { io, recorded } = recordingIo(env);
      assert.equal(await main(io), 0);
      assert.equal(recorded.calls.length, 1);
      assert.deepEqual(recorded.lines, [`Posted ${what} to Slack.`]);
    });
  }

  it("posts nothing, and passes, when no gate failed or was cancelled", async () => {
    const { io, recorded } = recordingIo({ ...CI, GATES: gates({ pytests: "success" }) });
    assert.equal(await main(io), 0);
    assert.equal(recorded.calls.length, 0);
    assert.deepEqual(recorded.lines, [
      "No gate failed or was cancelled, so there is nothing to post.",
    ]);
  });

  it("fails without a webhook on a push to the upstream repository", async () => {
    const { io, recorded } = recordingIo({ ...CI, PERMITIO_RND_SLACK_WEBHOOK_URL: "" });
    assert.equal(await main(io), 1);
    assert.equal(recorded.calls.length, 0);
    assert.deepEqual(recorded.lines, [
      "::error title=Slack not configured::PERMITIO_RND_SLACK_WEBHOOK_URL is not set on this " +
        "repository, so the CI alert was not posted. Add the secret to post it.",
    ]);
  });

  for (const [where, env] of [
    ["a fork", { GITHUB_REPOSITORY: "someone/PDP" }],
    ["a pull request", { GITHUB_EVENT_NAME: "pull_request" }],
  ] as const) {
    it(`skips the post with a notice without a webhook on ${where}`, async () => {
      const { io, recorded } = recordingIo({ ...CI, ...env, PERMITIO_RND_SLACK_WEBHOOK_URL: "" });
      assert.equal(await main(io), 0);
      assert.equal(recorded.calls.length, 0);
      assert.match(
        recorded.lines[0] ?? "",
        /^::notice title=Slack not configured::PERMITIO_RND_SLACK_WEBHOOK_URL is not set/,
      );
    });
  }

  it("fails when Slack refuses the post, naming the secret to check", async () => {
    const { io, recorded } = recordingIo(HARDENING, [
      new Response("channel_not_found", { status: 404 }),
    ]);
    assert.equal(await main(io), 1);
    assert.deepEqual(recorded.lines, [
      "::error title=Slack post failed::Slack answered 404 (channel_not_found). Check the " +
        "PERMITIO_RND_SLACK_WEBHOOK_URL secret.",
    ]);
  });

  it("fails when the secret is not a Slack webhook, posting nothing", async () => {
    const { io, recorded } = recordingIo({
      ...CI,
      PERMITIO_RND_SLACK_WEBHOOK_URL: "https://evil.example/services/T000/B000/planted",
    });
    assert.equal(await main(io), 1);
    assert.equal(recorded.calls.length, 0);
  });

  for (const [what, env] of [
    ["an unknown alert", { ...CI, GATE_ALERT: "deploy" }],
    ["GATES that is not JSON", { ...CI, GATES: "pytests, rust-ci" }],
    ["a gate with an unknown result", { ...CI, GATES: gates({ pytests: "neutral" }) }],
    ["no docker-scout counts from a report it read", { ...IMAGE_GATE, SCOUT_TOTAL: "" }],
    ["a commit that is not a sha", { ...HARDENING, GITHUB_SHA: "main" }],
  ] as const) {
    it(`exits 2 on ${what}, posting nothing`, async () => {
      const { io, recorded } = recordingIo(env);
      assert.equal(await main(io), 2);
      assert.equal(recorded.calls.length, 0);
      assert.match(recorded.lines[0] ?? "", /^::error title=Slack message not built::/);
    });
  }
});
