// Tests for release-slack.ts: `node --test .github/scripts/release-slack.test.ts`.
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  buildFailurePayload,
  buildReleasePayload,
  main,
  readFailedRelease,
  readJobs,
  readRelease,
  RELEASE_JOBS,
} from "./release-slack.ts";
import { type Block, InputError, type SlackPayload, validatePayload } from "./slack.ts";
import { posted, recordingIo, RUNNER_ENV, WEBHOOK } from "./slack-testing.ts";

const RELEASE_URL = "https://github.com/permitio/PDP/releases/tag/0.9.17";
const DIGEST = `sha256:${"ab".repeat(32)}`;
const HUB = "https://hub.docker.com/r/permitio/pdp-v2/tags?name=0.9.17";

const PASSED = {
  CHECK_RESULT: "success",
  TESTS_RESULT: "success",
  BUILD_RESULT: "success",
  SCAN_RESULT: "success",
  PUBLISH_RESULT: "success",
  VERIFY_RESULT: "success",
};

const ENV = {
  ...RUNNER_ENV,
  ...PASSED,
  GITHUB_REF_NAME: "0.9.17",
  GITHUB_EVENT_NAME: "release",
  PERMITIO_RND_SLACK_WEBHOOK_URL: WEBHOOK,
  RELEASE_TAG: "0.9.17",
  RELEASE_NAME: "PDP 0.9.17",
  RELEASE_URL,
  RELEASE_PRERELEASE: "false",
  INDEX_DIGEST: DIGEST,
};

const PRERELEASE = {
  ...ENV,
  GITHUB_REF_NAME: "0.9.18-rc1",
  RELEASE_TAG: "0.9.18-rc1",
  RELEASE_NAME: "",
  RELEASE_URL: "https://github.com/permitio/PDP/releases/tag/0.9.18-rc1",
  RELEASE_PRERELEASE: "true",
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

const RUN_LINK = "<https://github.com/permitio/PDP/actions/runs/42|View the run>";

describe("buildReleasePayload", () => {
  it("gives the tag, the release, Docker Hub, the digest, that latest moved, and the chart", () => {
    const payload = buildReleasePayload(readRelease(ENV));
    assert.equal(
      payload.text,
      ":rocket: permitio/pdp-v2:0.9.17 is on Docker Hub: `latest` now points to it.",
    );
    assert.deepEqual(payload.blocks.slice(0, 3), [
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: ":rocket: *permitio/pdp-v2:0.9.17 is on Docker Hub*: `latest` now points to it.",
        },
      },
      {
        type: "section",
        fields: [
          { type: "mrkdwn", text: `*Release*\n<${RELEASE_URL}|PDP 0.9.17>` },
          { type: "mrkdwn", text: `*Docker Hub*\n<${HUB}|permitio/pdp-v2:0.9.17>` },
          { type: "mrkdwn", text: `*Index digest*\n\`${DIGEST}\`` },
        ],
      },
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: "*Next*: bump `charts/pdp` appVersion to `0.9.17` in a PR.",
        },
      },
    ]);
    assert.deepEqual(validatePayload(payload), payload);
    assert.ok(blockTexts(payload).some((text) => text.includes(RUN_LINK)));
  });

  it("says a pre-release left latest alone, and asks for no chart bump", () => {
    const payload = buildReleasePayload(readRelease(PRERELEASE));
    assert.equal(
      payload.text,
      ":rocket: permitio/pdp-v2:0.9.18-rc1 is on Docker Hub: a pre-release; `latest` did not move.",
    );
    assert.ok(!blockTexts(payload).some((text) => text.includes("charts/pdp")));
    // A release without a name is linked by its tag.
    assert.ok(blockTexts(payload).some((text) => text.includes("|0.9.18-rc1>")));
  });

  it("names main as the branch, not the tag the run was started from", () => {
    const context = readRelease(ENV).context;
    assert.equal(context.branch, "main");
  });

  it("escapes a release name that tries to ping, link or format", () => {
    const payload = buildReleasePayload(
      readRelease({ ...ENV, RELEASE_NAME: "<!channel> *big* <https://evil.example|x>" }),
    );
    const release = blockTexts(payload).find((text) => text.startsWith("*Release*")) ?? "";
    assert.ok(!release.includes("<!channel>"), release);
    assert.ok(!release.includes("<https://evil.example"), release);
    assert.ok(release.includes("&lt;!channel&gt;"), release);
  });
});

describe("readRelease", () => {
  for (const tag of ["0.9.17", "v0.9.17", "1.0.0-rc1", "1.0.0-rc.2", "1.0.0-beta3"]) {
    it(`reads the release tag ${tag}`, () => {
      assert.equal(readRelease({ ...ENV, RELEASE_TAG: tag }).tag, tag);
    });
  }

  for (const tag of ["latest", "0.9", "0.9.17-alpha1", "0.9.17\n", "0.9.17-rc1 "]) {
    it(`refuses the tag ${JSON.stringify(tag)}`, () => {
      assert.throws(() => readRelease({ ...ENV, RELEASE_TAG: tag }), InputError);
    });
  }

  for (const digest of ["", "sha256:abc", `sha512:${"ab".repeat(32)}`, `${DIGEST} `]) {
    it(`refuses the index digest ${JSON.stringify(digest)}`, () => {
      assert.throws(() => readRelease({ ...ENV, INDEX_DIGEST: digest }), InputError);
    });
  }

  it("refuses a pre-release flag that is not true or false", () => {
    assert.throws(() => readRelease({ ...ENV, RELEASE_PRERELEASE: "yes" }), InputError);
  });

  it("refuses a release link outside this repository", () => {
    assert.throws(
      () => readFailedRelease({ ...ENV, RELEASE_URL: "https://evil.example/releases/0.9.17" }),
      InputError,
    );
  });
});

describe("buildFailurePayload", () => {
  it("says what the first job that stopped means, and marks every job", () => {
    const jobs = readJobs({
      ...ENV,
      SCAN_RESULT: "failure",
      PUBLISH_RESULT: "skipped",
      VERIFY_RESULT: "skipped",
    });
    const payload = buildFailurePayload(readFailedRelease(ENV), jobs);
    assert.equal(
      payload.text,
      ":x: Release failed: permitio/pdp-v2:0.9.17. scan-pdp-release failed.",
    );
    assert.deepEqual(payload.blocks[0], {
      type: "header",
      text: { type: "plain_text", text: ":x: Release failed: permitio/pdp-v2:0.9.17", emoji: true },
    });
    const texts = blockTexts(payload);
    assert.ok(
      texts.includes(
        "*permitio/pdp-v2:0.9.17 was not released*: scan-pdp-release failed. The pre-publish " +
          "scan did not pass. Nothing reached Docker Hub, and ECS was not touched. The run says " +
          "which platform failed and why.",
      ),
      texts.join("\n"),
    );
    assert.ok(
      texts.includes(
        "*Jobs*\n:white_check_mark: check-release\n:white_check_mark: pdp-tests\n" +
          ":white_check_mark: build-pdp-release\n:x: scan-pdp-release failed\n" +
          ":x: publish-pdp-release did not run\n:x: verify-pdp-release did not run",
      ),
      texts.join("\n"),
    );
    assert.deepEqual(validatePayload(payload), payload);
  });

  it("names every job that stopped, and explains the first", () => {
    const jobs = readJobs({ ...ENV, BUILD_RESULT: "cancelled", VERIFY_RESULT: "failure" });
    const payload = buildFailurePayload(readFailedRelease(ENV), jobs);
    assert.ok(
      payload.text.endsWith("build-pdp-release was cancelled; verify-pdp-release failed."),
      payload.text,
    );
    assert.ok(blockTexts(payload).some((text) => text.includes("The image did not build.")));
  });

  it("says no job ran when every job was skipped", () => {
    const skipped = Object.fromEntries(Object.keys(PASSED).map((name) => [name, "skipped"]));
    const payload = buildFailurePayload(readFailedRelease(ENV), readJobs({ ...ENV, ...skipped }));
    assert.equal(payload.text, ":x: Release failed: permitio/pdp-v2:0.9.17. No job ran.");
  });
});

describe("main", () => {
  it("posts the announcement to the R&D webhook, never to the security channel", async () => {
    const { io, recorded } = recordingIo({
      ...ENV,
      PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL:
        "https://hooks.slack.com/services/T000/B000/security",
    });
    assert.equal(await main(io), 0);
    assert.equal(recorded.calls.length, 1);
    assert.equal(recorded.calls[0]?.url, WEBHOOK);
    assert.ok(posted(recorded)[0]?.text.startsWith(":rocket: permitio/pdp-v2:0.9.17 is on"));
    assert.deepEqual(recorded.lines, ["Posted the release announcement to Slack."]);
  });

  for (const job of RELEASE_JOBS) {
    for (const result of ["failure", "cancelled"] as const) {
      it(`posts that the release failed when ${job.name} ended ${result}`, async () => {
        const { io, recorded } = recordingIo({ ...ENV, [job.variable]: result, INDEX_DIGEST: "" });
        assert.equal(await main(io), 0);
        const [payload] = posted(recorded);
        assert.ok(payload !== undefined);
        assert.ok(
          payload.text.startsWith(":x: Release failed: permitio/pdp-v2:0.9.17. "),
          payload.text,
        );
        const texts = blockTexts(payload);
        assert.ok(texts.some((text) => text.includes(RUN_LINK)));
        assert.ok(texts.some((text) => text.includes(job.stopped)));
        assert.ok(
          texts.some((text) =>
            text.split("\n").some((line) => line.startsWith(`:x: ${job.name} `)),
          ),
        );
        assert.deepEqual(recorded.lines, ["Posted that the release failed to Slack."]);
      });
    }
  }

  it("posts that the release failed on a tag check-release refused", async () => {
    const { io, recorded } = recordingIo({
      ...ENV,
      RELEASE_TAG: "latest",
      CHECK_RESULT: "failure",
      TESTS_RESULT: "skipped",
      BUILD_RESULT: "skipped",
      SCAN_RESULT: "skipped",
      PUBLISH_RESULT: "skipped",
      VERIFY_RESULT: "skipped",
      INDEX_DIGEST: "",
    });
    assert.equal(await main(io), 0);
    assert.ok(posted(recorded)[0]?.text.startsWith(":x: Release failed: permitio/pdp-v2:latest."));
  });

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
      RELEASE_URL: "https://github.com/someone/PDP/releases/tag/0.9.17",
      PERMITIO_RND_SLACK_WEBHOOK_URL: "",
    });
    assert.equal(await main(io), 0);
    assert.equal(recorded.calls.length, 0);
    assert.match(
      recorded.lines[0] ?? "",
      /^::notice title=Slack not configured::PERMITIO_RND_SLACK_WEBHOOK_URL is not set/,
    );
  });

  it("fails when Slack refuses the post", async () => {
    const { io } = recordingIo(ENV, [new Response("channel_not_found", { status: 404 })]);
    assert.equal(await main(io), 1);
  });

  it("fails when Slack refuses the alert that the release failed", async () => {
    const { io } = recordingIo({ ...ENV, PUBLISH_RESULT: "failure" }, [
      new Response("invalid_blocks", { status: 400 }),
    ]);
    assert.equal(await main(io), 1);
  });

  it("exits 2 when every job passed but the digest is missing, posting nothing", async () => {
    const { io, recorded } = recordingIo({ ...ENV, INDEX_DIGEST: "" });
    assert.equal(await main(io), 2);
    assert.equal(recorded.calls.length, 0);
  });

  for (const [name, value] of [
    ["PUBLISH_RESULT", ""],
    ["SCAN_RESULT", "neutral"],
    ["RELEASE_URL", "https://evil.example/releases/0.9.17"],
  ] as const) {
    it(`exits 2 on ${name}=${JSON.stringify(value)}, posting nothing`, async () => {
      const { io, recorded } = recordingIo({ ...ENV, PUBLISH_RESULT: "failure", [name]: value });
      assert.equal(await main(io), 2);
      assert.equal(recorded.calls.length, 0);
    });
  }
});
