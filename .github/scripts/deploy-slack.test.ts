// Tests for deploy-slack.ts: `node --test .github/scripts/deploy-slack.test.ts`.
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildDeployPayload, deployEnded, main, readDeploy } from "./deploy-slack.ts";
import { type Block, InputError, type SlackPayload, validatePayload } from "./slack.ts";
import { posted, recordingIo, RUNNER_ENV, WEBHOOK } from "./slack-testing.ts";

const ENV = {
  ...RUNNER_ENV,
  GITHUB_REF_NAME: "0.9.17",
  GITHUB_EVENT_NAME: "release",
  PERMITIO_RND_SLACK_WEBHOOK_URL: WEBHOOK,
  DEPLOY_RESULT: "success",
  RELEASE_TAG: "0.9.17",
};

const RUN_LINK = "<https://github.com/permitio/PDP/actions/runs/42|View the run>";
const CONTEXT = {
  type: "context",
  elements: [
    {
      type: "mrkdwn",
      text:
        "Branch `main` · Commit <https://github.com/permitio/PDP/commit/" +
        `${RUNNER_ENV.GITHUB_SHA}|0123456> · ${RUN_LINK}`,
    },
  ],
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

describe("buildDeployPayload", () => {
  it("says the redeploy passed, with the image and the run", () => {
    const payload = buildDeployPayload(readDeploy(ENV));

    assert.deepEqual(payload, {
      text: ":white_check_mark: The production redeploy of `permitio/pdp-v2:0.9.17` passed.",
      blocks: [
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text:
              ":white_check_mark: *The production redeploy of `permitio/pdp-v2:0.9.17` " +
              "passed*: ECS started a new deployment of the PDP fleet's service.",
          },
        },
        CONTEXT,
      ],
      unfurl_links: false,
      unfurl_media: false,
    });
    assert.deepEqual(validatePayload(payload), payload);
  });

  it("says the redeploy failed, that the image is published, and what to do", () => {
    const payload = buildDeployPayload(readDeploy({ ...ENV, DEPLOY_RESULT: "failure" }));

    assert.deepEqual(payload, {
      text: ":x: The production redeploy of `permitio/pdp-v2:0.9.17` failed.",
      blocks: [
        {
          type: "header",
          text: {
            type: "plain_text",
            text: ":x: Production redeploy failed: permitio/pdp-v2:0.9.17",
            emoji: true,
          },
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text:
              "*The production redeploy of `permitio/pdp-v2:0.9.17` failed*. The image is on " +
              "Docker Hub, `latest` points to it and its attestations verified, but ECS may " +
              "not have started a new deployment of the PDP fleet's service. Read the run, " +
              "then re-run update-pdp-api-ecs-service.",
          },
        },
        CONTEXT,
      ],
      unfurl_links: false,
      unfurl_media: false,
    });
    assert.deepEqual(validatePayload(payload), payload);
  });

  it("says a cancelled redeploy was cancelled or timed out", () => {
    const payload = buildDeployPayload(readDeploy({ ...ENV, DEPLOY_RESULT: "cancelled" }));

    assert.equal(
      payload.text,
      ":x: The production redeploy of `permitio/pdp-v2:0.9.17` was cancelled or timed out.",
    );
    assert.equal(
      blockTexts(payload)[0],
      ":x: Production redeploy was cancelled or timed out: permitio/pdp-v2:0.9.17",
    );
    assert.deepEqual(validatePayload(payload), payload);
  });

  it("keeps the longest release tag within Slack's limits", () => {
    const tag = "v400.1000.20000-beta.123";
    for (const result of ["success", "failure", "cancelled"]) {
      const payload = buildDeployPayload(
        readDeploy({ ...ENV, RELEASE_TAG: tag, DEPLOY_RESULT: result }),
      );
      assert.deepEqual(validatePayload(payload), payload);
      assert.ok(payload.text.includes(`\`permitio/pdp-v2:${tag}\``), payload.text);
    }
  });
});

describe("deployEnded", () => {
  it("words each result the redeploy can end with", () => {
    assert.equal(deployEnded("success"), "passed");
    assert.equal(deployEnded("failure"), "failed");
    assert.equal(deployEnded("cancelled"), "was cancelled or timed out");
  });
});

describe("readDeploy", () => {
  it("names main as the branch, not the tag the run was started from", () => {
    assert.equal(readDeploy(ENV).context.branch, "main");
  });

  for (const tag of ["0.9.17", "v0.9.17", "1.0.0-rc1", "1.0.0-beta.3"]) {
    it(`reads the release tag ${tag}`, () => {
      assert.equal(readDeploy({ ...ENV, RELEASE_TAG: tag }).tag, tag);
    });
  }

  for (const tag of ["", "latest", "0.9", "0.9.17-alpha1", "0.9.17\n", "<!channel>"]) {
    it(`refuses the tag ${JSON.stringify(tag)}`, () => {
      assert.throws(() => readDeploy({ ...ENV, RELEASE_TAG: tag }), InputError);
    });
  }

  it("refuses a redeploy that did not run: notify-deploy runs only after one that did", () => {
    assert.throws(
      () => readDeploy({ ...ENV, DEPLOY_RESULT: "skipped" }),
      /DEPLOY_RESULT is "skipped": notify-deploy runs only when update-pdp-api-ecs-service ran/,
    );
  });

  for (const result of ["", "neutral", "Success"]) {
    it(`refuses the result ${JSON.stringify(result)}`, () => {
      assert.throws(() => readDeploy({ ...ENV, DEPLOY_RESULT: result }), InputError);
    });
  }
});

describe("main", () => {
  it("posts that the redeploy passed to the R&D webhook, never the security one", async () => {
    const { io, recorded } = recordingIo({
      ...ENV,
      PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL:
        "https://hooks.slack.com/services/T000/B000/security",
    });

    assert.equal(await main(io), 0);
    assert.deepEqual(recorded.calls.map((call) => call.url), [WEBHOOK]);
    assert.ok(posted(recorded)[0]?.text.startsWith(":white_check_mark: The production redeploy"));
    assert.deepEqual(recorded.lines, ["Posted that the production redeploy passed to Slack."]);
  });

  for (const [result, how] of [
    ["failure", "failed"],
    ["cancelled", "was cancelled or timed out"],
  ] as const) {
    it(`posts that the redeploy ${how}`, async () => {
      const { io, recorded } = recordingIo({ ...ENV, DEPLOY_RESULT: result });

      assert.equal(await main(io), 0);
      const [payload] = posted(recorded);
      assert.ok(payload !== undefined);
      assert.equal(
        payload.text,
        `:x: The production redeploy of \`permitio/pdp-v2:0.9.17\` ${how}.`,
      );
      assert.ok(blockTexts(payload).some((text) => text.includes(RUN_LINK)));
      assert.deepEqual(recorded.lines, [`Posted that the production redeploy ${how} to Slack.`]);
    });
  }

  it("fails without a webhook on a release of the upstream repository", async () => {
    const { io, recorded } = recordingIo({ ...ENV, PERMITIO_RND_SLACK_WEBHOOK_URL: "" });

    assert.equal(await main(io), 1);
    assert.equal(recorded.calls.length, 0);
    assert.match(
      recorded.lines[0] ?? "",
      /^::error title=Slack not configured::PERMITIO_RND_SLACK_WEBHOOK_URL is not set/,
    );
  });

  it("skips the post with a notice without a webhook on a fork", async () => {
    const { io, recorded } = recordingIo({
      ...ENV,
      GITHUB_REPOSITORY: "someone/PDP",
      PERMITIO_RND_SLACK_WEBHOOK_URL: "",
    });

    assert.equal(await main(io), 0);
    assert.equal(recorded.calls.length, 0);
    assert.match(
      recorded.lines[0] ?? "",
      /^::notice title=Slack not configured::PERMITIO_RND_SLACK_WEBHOOK_URL is not set/,
    );
  });

  it("fails when the webhook is not Slack's, without posting", async () => {
    const { io, recorded } = recordingIo({
      ...ENV,
      PERMITIO_RND_SLACK_WEBHOOK_URL: "https://evil.example/services/T000/B000/x",
    });

    assert.equal(await main(io), 1);
    assert.equal(recorded.calls.length, 0);
    assert.match(
      recorded.lines[0] ?? "",
      /^::error title=Slack post failed::PERMITIO_RND_SLACK_WEBHOOK_URL is not an https:/,
    );
  });

  it("fails when Slack refuses the post, naming the secret to check", async () => {
    const { io, recorded } = recordingIo({ ...ENV, DEPLOY_RESULT: "failure" }, [
      new Response("invalid_blocks", { status: 400 }),
    ]);

    assert.equal(await main(io), 1);
    assert.deepEqual(recorded.lines, [
      "::error title=Slack post failed::Slack answered 400 (invalid_blocks). " +
        "Check the PERMITIO_RND_SLACK_WEBHOOK_URL secret.",
    ]);
  });

  for (const [name, value] of [
    ["DEPLOY_RESULT", "skipped"],
    ["DEPLOY_RESULT", ""],
    ["RELEASE_TAG", "latest"],
    ["GITHUB_RUN_ID", "not-a-number"],
  ] as const) {
    it(`exits 2 on ${name}=${JSON.stringify(value)}, posting nothing`, async () => {
      const { io, recorded } = recordingIo({ ...ENV, [name]: value });

      assert.equal(await main(io), 2);
      assert.equal(recorded.calls.length, 0);
      assert.match(recorded.lines[0] ?? "", /^::error title=Slack message not built::/);
    });
  }
});
