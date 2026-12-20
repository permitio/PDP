// Runs each Slack notify job's last step, "Post that the run failed", from its workflow
// (run-failed-step.ts), and checks that validatePayload takes what it posts as it is: for
// a plain run, and for a tag, a branch and a detail that try to ping, link, format or run
// past Slack's limits.
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { fillExpressions, runFailedStep } from "./run-failed-step.ts";
import { ended, JOB_RESULTS, type SlackPayload, TRUNCATED, validatePayload } from "./slack.ts";
import { posted, recordingIo, RUNNER_ENV, WEBHOOK } from "./slack-testing.ts";

const WORKFLOWS = [
  {
    file: "scheduled-security-scan.yml",
    job: "notify",
    secret: "PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL",
    shows: "GITHUB_REF_NAME",
  },
  {
    file: "release.yml",
    job: "notify",
    secret: "PERMITIO_RND_SLACK_WEBHOOK_URL",
    shows: "RELEASE_TAG",
  },
  {
    file: "release.yml",
    job: "notify-deploy",
    secret: "PERMITIO_RND_SLACK_WEBHOOK_URL",
    shows: "RELEASE_TAG",
  },
  {
    file: "tests.yml",
    job: "notify-gate-failure",
    secret: "PERMITIO_RND_SLACK_WEBHOOK_URL",
    shows: "GITHUB_REF_NAME",
  },
  {
    file: "tests.yml",
    job: "notify-ci-failure",
    secret: "PERMITIO_RND_SLACK_WEBHOOK_URL",
    shows: "GITHUB_REF_NAME",
  },
  {
    file: "workflow-hardening.yml",
    job: "notify-hardening-failure",
    secret: "PERMITIO_RND_SLACK_WEBHOOK_URL",
    shows: "GITHUB_REF_NAME",
  },
  {
    file: "scratch-env-sweep.yml",
    job: "notify",
    secret: "PERMITIO_RND_SLACK_WEBHOOK_URL",
    shows: "GITHUB_REF_NAME",
  },
] as const;

const BASE_ENV = {
  ...RUNNER_ENV,
  GITHUB_EVENT_NAME: "schedule",
  RELEASE_TAG: "0.9.17",
  PUBLISH_RESULT: "failure",
  DEPLOY_RESULT: "failure",
  SWEEP_RESULT: "failure",
};

const RUN_LINK = "<https://github.com/permitio/PDP/actions/runs/42|View the run>";

// Text that tries to ping, link and format itself, with control and format characters.
const SPECIAL =
  "<!channel> @here & *bold* _it_ ~s~ `code` |pipe| <https://evil.example|click> " +
  "\u202Ertl\u200B \u{1F680}\nnext line\ttab\u0007";

// Tag or branch names that try what SPECIAL does, or run past Slack's 3000 characters
// once escaped: every `&` becomes five, and an emoji counts as two.
const HOSTILE = [
  { name: "special characters", value: SPECIAL },
  { name: "special characters, long", value: `${SPECIAL} `.repeat(80) },
  { name: "ampersands", value: "&".repeat(3000) },
  { name: "emoji", value: "\u{1F680}".repeat(3000) },
  { name: "angle brackets after text", value: `release-${"<".repeat(3000)}` },
];

async function runStep(
  file: string,
  env: Readonly<Record<string, string>>,
  job = "notify",
): Promise<{ status: number; payloads: SlackPayload[]; urls: string[]; lines: string[] }> {
  const { io, recorded } = recordingIo({ ...BASE_ENV, ...env });
  const status = await runFailedStep(file, job)(io);
  return {
    status,
    payloads: posted(recorded),
    urls: recorded.calls.map((call) => call.url),
    lines: recorded.lines,
  };
}

function sectionText(payload: SlackPayload): string {
  const section = payload.blocks[1];
  assert.ok(section?.type === "section" && "text" in section, "no section text");
  return section.text.text;
}

describe("the post that the run failed", () => {
  for (const { file, job, secret, shows } of WORKFLOWS) {
    it(`${file} ${job}: posts valid Block Kit, as written, to the job's webhook`, async () => {
      const { status, payloads, urls, lines } = await runStep(file, { [secret]: WEBHOOK }, job);

      assert.equal(status, 0, lines.join("\n"));
      assert.deepEqual(lines, ["Posted that the run failed to Slack."]);
      assert.deepEqual(urls, [WEBHOOK]);
      const [payload] = payloads;
      assert.ok(payload !== undefined);
      assert.deepEqual(validatePayload(payload), payload);
      assert.equal(payload.blocks[0]?.type, "header");
      assert.match(payload.text, /^:(rotating_light|x): .+ failed(?: or was cancelled)?$/);
      assert.ok(sectionText(payload).includes(BASE_ENV[shows]), sectionText(payload));
      assert.deepEqual(payload.blocks[2], {
        type: "context",
        elements: [{ type: "mrkdwn", text: RUN_LINK }],
      });
    });

    for (const { name, value } of HOSTILE) {
      it(`${file} ${job}: keeps a tag or branch of ${name} inert and in limits`, async () => {
        const env = { [secret]: WEBHOOK, GITHUB_REF_NAME: value, RELEASE_TAG: value };
        const { status, payloads, lines } = await runStep(file, env, job);

        assert.equal(status, 0, lines.join("\n"));
        const [payload] = payloads;
        assert.ok(payload !== undefined);
        // validatePayload throws on a ping, a link or an unescaped `&`, `<` or `>`, and
        // cuts a text over Slack's limit, which would show TRUNCATED.
        assert.deepEqual(validatePayload(payload), payload);
        assert.ok(!JSON.stringify(payload).includes(TRUNCATED));
        assert.doesNotMatch(sectionText(payload), /[\n\t\u0007\u202E]|[^@]\u200B/u);
      });
    }

    it(`${file} ${job}: fails without its webhook on permitio/PDP, posting nothing`, async () => {
      const { status, payloads, lines } = await runStep(file, {}, job);

      assert.equal(status, 1);
      assert.deepEqual(payloads, []);
      assert.deepEqual(lines, [
        `::error title=Slack not configured::${secret} is not set, so Slack was not told ` +
          "that this run failed.",
      ]);
    });
  }

  it("throws when Slack refuses the post, which the stand-in curl cannot show", async () => {
    const { io } = recordingIo({ ...BASE_ENV, PERMITIO_RND_SLACK_WEBHOOK_URL: WEBHOOK }, [
      new Response("invalid_blocks", { status: 400 }),
    ]);

    await assert.rejects(runFailedStep("release.yml")(io), /Slack answered 400/);
  });

  it("throws for a workflow with no such step", async () => {
    const { io } = recordingIo(BASE_ENV);

    await assert.rejects(
      runFailedStep("helm_release.yml")(io),
      /helm_release\.yml has no notify step/,
    );
  });

  it("reads the step of the job it names, and throws when that job has none", async () => {
    const env = { ...BASE_ENV, PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL: WEBHOOK };
    const { io } = recordingIo(env);

    assert.equal(await runFailedStep("scheduled-security-scan.yml", "notify")(io), 0);
    await assert.rejects(
      runFailedStep("scheduled-security-scan.yml", "trufflehog")(io),
      /scheduled-security-scan\.yml has no trufflehog step named "Post that the run failed"/,
    );
  });
});

describe("how the post that the run failed says a job ended", () => {
  const job = { file: "release.yml", env: { PERMITIO_RND_SLACK_WEBHOOK_URL: WEBHOOK } };

  for (const result of JOB_RESULTS) {
    it(`says a job that ended ${result} ${ended(result)}, as the Slack scripts do`, async () => {
      const { payloads } = await runStep(job.file, { ...job.env, PUBLISH_RESULT: result });

      const [payload] = payloads;
      assert.ok(payload !== undefined);
      assert.ok(
        sectionText(payload).endsWith(
          `could not post its result. The publish-pdp-release job ${ended(result)}.`,
        ),
        sectionText(payload),
      );
    });
  }

  it("says a job has no result when GitHub gives none", async () => {
    const { payloads } = await runStep(job.file, { ...job.env, PUBLISH_RESULT: "" });

    assert.ok(payloads[0] !== undefined);
    assert.ok(sectionText(payloads[0]).endsWith("The publish-pdp-release job has no result."));
  });

  it("says how the redeploy ended in the deploy notice's post", async () => {
    const env = { ...job.env, DEPLOY_RESULT: "cancelled" };
    const { payloads } = await runStep(job.file, env, "notify-deploy");

    assert.ok(payloads[0] !== undefined);
    assert.equal(payloads[0].text, ":x: Deploy alert: the release workflow failed");
    assert.equal(
      sectionText(payloads[0]),
      "The release workflow for 0.9.17 could not post the production redeploy's result. " +
        "The update-pdp-api-ecs-service job was cancelled.",
    );
  });

  it("says how the sweep job ended in the scratch environment sweep's post", async () => {
    const env = { ...job.env, SWEEP_RESULT: "cancelled", GITHUB_EVENT_NAME: "workflow_dispatch" };
    const { payloads } = await runStep("scratch-env-sweep.yml", env);

    assert.ok(payloads[0] !== undefined);
    assert.equal(
      payloads[0].text,
      ":rotating_light: Sweep alert: the Scratch Environment Sweep workflow failed",
    );
    assert.equal(
      sectionText(payloads[0]),
      "The Scratch Environment Sweep run of permitio/PDP (main) could not post its result. " +
        "The sweep job was cancelled.",
    );
  });

  it("adds no job to the security scan's post, which sets no RESULT_OF", async () => {
    const env = { PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL: WEBHOOK };
    const { payloads } = await runStep("scheduled-security-scan.yml", env);

    assert.ok(payloads[0] !== undefined);
    assert.ok(sectionText(payloads[0]).endsWith("nothing is known about this scan."));
  });

  for (const [file, job, title, detail] of [
    [
      "tests.yml",
      "notify-gate-failure",
      ":rotating_light: Image gate alert: the image gate failed or was cancelled",
      "The image gate, docker-scout, failed or was cancelled on main, and its alert could " +
        "not be posted.",
    ],
    [
      "tests.yml",
      "notify-ci-failure",
      ":rotating_light: CI alert: a gate failed or was cancelled",
      "A gate failed or was cancelled on main, and the alert that names it could not be " +
        "posted.",
    ],
    [
      "workflow-hardening.yml",
      "notify-hardening-failure",
      ":rotating_light: Workflow Hardening alert: the check failed or was cancelled",
      "Workflow Hardening failed or was cancelled on main, and the alert that says so could " +
        "not be posted.",
    ],
  ] as const) {
    it(`adds no job to ${file} ${job}'s post, which runs only after a gate stopped`, async () => {
      const env = { PERMITIO_RND_SLACK_WEBHOOK_URL: WEBHOOK, GITHUB_EVENT_NAME: "push" };
      const { payloads } = await runStep(file, env, job);

      assert.ok(payloads[0] !== undefined);
      assert.equal(payloads[0].text, title);
      assert.equal(sectionText(payloads[0]), detail);
    });
  }
});

describe("fillExpressions", () => {
  it("fills in each expression it knows from its variable, and an unset one as empty", () => {
    const env = { GITHUB_REF_NAME: "main", RELEASE_TAG: "v1" };

    assert.equal(
      fillExpressions(
        "${{ github.ref_name }}, ${{github.event.release.tag_name}}, " +
          "${{ needs.publish-pdp-release.result }}.",
        env,
        "x.yml",
      ),
      "main, v1, .",
    );
  });

  it("throws on an expression it does not know, naming the workflow", () => {
    assert.throws(
      () => fillExpressions("${{ github.actor }}", {}, "x.yml"),
      /x\.yml: "Post that the run failed" uses \$\{\{ github\.actor \}\}/,
    );
  });
});
