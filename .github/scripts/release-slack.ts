// Posts a release's outcome to the R&D channel: the notify job of
// .github/workflows/release.yml runs `node .github/scripts/release-slack.ts` once every job
// before the production redeploy has ended, whatever their results, and posts through slack.ts.
// - When every job passed, Docker Hub has permitio/pdp-v2:<tag> and its attestations verified.
//   The announcement gives the tag, the release's name and link, the Docker Hub link, the
//   image index digest, and whether `latest` moved to it (a stable release) or not (a
//   pre-release). A stable release also carries the reminder to bump charts/pdp's appVersion.
// - Otherwise the release failed. The alert names the tag, says what the first job that
//   stopped means for the release (nothing published, ECS not touched ...), links the release
//   and the run, and marks each job that failed, was cancelled or did not run with :x:.
// The production redeploy that follows a stable release posts its own message
// (deploy-slack.ts, from the notify-deploy job).
//
// Input, through the environment:
// - PERMITIO_RND_SLACK_WEBHOOK_URL: the R&D channel's incoming webhook,
//   https://hooks.slack.com/services/... When it is not set, slack.ts's runStep fails the
//   step on the upstream repository, and skips the post with a notice on a fork.
// - CHECK_RESULT, TESTS_RESULT, BUILD_RESULT, SCAN_RESULT, PUBLISH_RESULT and VERIFY_RESULT:
//   the result of each job before this one.
// - RELEASE_TAG, RELEASE_NAME (empty when the release has none) and RELEASE_URL, from the
//   release event; RELEASE_PRERELEASE, `true` or `false`.
// - INDEX_DIGEST: the digest of the image index the publish job pushed; empty when it failed.
// - GITHUB_SERVER_URL, GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_SHA, GITHUB_REF_NAME and
//   GITHUB_EVENT_NAME come from the runner.
//
// Exit codes: 0 posted, or no webhook on a fork (a notice); 1 Slack did not take the
// message, PERMITIO_RND_SLACK_WEBHOOK_URL is not a Slack webhook, or it is not set on the
// upstream repository; 2 an input is missing or invalid. On 1 or 2 the workflow's next step
// posts that the release workflow failed, without this script. No job needs the notify job,
// so none of these can stop the release.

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
  type JobResult,
  jobResult,
  matching,
  type Message,
  processIo,
  required,
  type RunContext,
  runContext,
  runStep,
  section,
  type SlackPayload,
} from "./slack.ts";

export const SECRET_NAME = "PERMITIO_RND_SLACK_WEBHOOK_URL";
const IMAGE = "permitio/pdp-v2";
const DOCKER_HUB_TAGS = "https://hub.docker.com/r/permitio/pdp-v2/tags";
const MAIN = "main";

export interface Release {
  readonly context: RunContext;
  readonly tag: string;
  readonly name: string;
  readonly url: string;
  readonly prerelease: boolean;
  /** The digest of the image index the publish job pushed. */
  readonly indexDigest: string;
}

/**
 * The jobs before notify in release.yml, in order, as the run's page names them, with what
 * the release's state is when each is the first that stopped.
 */
export const RELEASE_JOBS = [
  {
    variable: "CHECK_RESULT",
    name: "check-release",
    stopped:
      "The tag is not semver, its pre-release flag does not match its -rc or -beta suffix, " +
      "or its commit is not on main. Nothing was built, published or deployed.",
  },
  {
    variable: "TESTS_RESULT",
    name: "pdp-tests",
    stopped:
      "The release tests did not pass. Nothing was built or published, and ECS was not touched.",
  },
  {
    variable: "BUILD_RESULT",
    name: "build-pdp-release",
    stopped:
      "The image did not build. Nothing was scanned or published, and ECS was not touched.",
  },
  {
    variable: "SCAN_RESULT",
    name: "scan-pdp-release",
    stopped:
      "The pre-publish scan did not pass. Nothing reached Docker Hub, and ECS was not " +
      "touched. The run says which platform failed and why.",
  },
  {
    variable: "PUBLISH_RESULT",
    name: "publish-pdp-release",
    stopped:
      "The image passed its scan, but the push to Docker Hub did not finish. Check the OIDC " +
      "exchange under Docker Home, OIDC connections, Failures. ECS was not touched.",
  },
  {
    variable: "VERIFY_RESULT",
    name: "verify-pdp-release",
    stopped:
      "The image was pushed, but its attestations did not verify against Docker Hub. ECS " +
      "was not touched.",
  },
] as const;

export interface JobOutcome {
  readonly name: string;
  readonly result: JobResult;
  /** What the release's state is when this is the first job that stopped. */
  readonly stopped: string;
}

/** A release whose run did not pass: what the alert can say even when its inputs are odd. */
export interface FailedRelease {
  readonly context: RunContext;
  readonly tag: string;
  readonly name: string;
  readonly url: string;
}

function releaseLink(release: FailedRelease): string {
  const name = escapeMrkdwn(release.name === "" ? release.tag : release.name, 150);
  return `<${release.url}|${name}>`;
}

/**
 * The alert for a release that was not published and verified, or did not finish: a header
 * naming the tag, what the first job that stopped means for the release, and each job's
 * result, :x: for every one that did not pass.
 */
export function buildFailurePayload(
  release: FailedRelease,
  jobs: readonly JobOutcome[],
): SlackPayload {
  const tag = escapeMrkdwn(release.tag);
  const stopped = jobs.filter((job) => job.result === "failure" || job.result === "cancelled");
  const why =
    stopped.length === 0
      ? "No job ran"
      : stopped.map((job) => `${job.name} ${ended(job.result)}`).join("; ");
  const first = stopped[0];
  const consequence = first === undefined ? "" : ` ${first.stopped}`;
  const lines = jobs.map((job) =>
    job.result === "success"
      ? `:white_check_mark: ${job.name}`
      : `:x: ${job.name} ${ended(job.result)}`,
  );
  return {
    text: `:x: Release failed: ${IMAGE}:${tag}. ${why}.`,
    blocks: [
      header(`:x: Release failed: ${IMAGE}:${release.tag}`),
      section(`*${IMAGE}:${tag} was not released*: ${why}.${consequence}`),
      {
        type: "section",
        fields: [
          { type: "mrkdwn", text: `*Release*\n${releaseLink(release)}` },
          { type: "mrkdwn", text: `*Jobs*\n${lines.join("\n")}` },
        ],
      },
      contextBlock(release.context),
    ],
    unfurl_links: false,
    unfurl_media: false,
  };
}

export function buildReleasePayload(release: Release): SlackPayload {
  const tag = escapeMrkdwn(release.tag);
  const hub = `${DOCKER_HUB_TAGS}?name=${encodeURIComponent(release.tag)}`;
  const what = release.prerelease
    ? `a pre-release; ${codeSpan("latest")} did not move`
    : `${codeSpan("latest")} now points to it`;
  const blocks: Block[] = [
    section(`:rocket: *${IMAGE}:${tag} is on Docker Hub*: ${what}.`),
    {
      type: "section",
      fields: [
        { type: "mrkdwn", text: `*Release*\n${releaseLink(release)}` },
        { type: "mrkdwn", text: `*Docker Hub*\n<${hub}|${IMAGE}:${tag}>` },
        { type: "mrkdwn", text: `*Index digest*\n${codeSpan(release.indexDigest)}` },
      ],
    },
  ];
  if (!release.prerelease) {
    const chart = codeSpan("charts/pdp");
    blocks.push(section(`*Next*: bump ${chart} appVersion to ${codeSpan(release.tag)} in a PR.`));
  }
  return {
    text: `:rocket: ${IMAGE}:${tag} is on Docker Hub: ${what}.`,
    blocks: [...blocks, contextBlock(release.context)],
    unfurl_links: false,
    unfurl_media: false,
  };
}

// A release tag as check_release_tag.sh accepts it: X.Y.Z with an optional `v`, then
// optionally -rcN or -betaN (with or without a dot before N).
export const TAG = /^v?[0-9]+\.[0-9]+\.[0-9]+(?:-(?:rc|beta)\.?[0-9]+)?$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;

function readBoolean(env: Env, name: string): boolean {
  const value = required(env, name);
  if (value !== "true" && value !== "false") {
    throw new InputError(`${name} is "${value}", not true or false.`);
  }
  return value === "true";
}

/** The release's tag, name and link, which the event gives whether or not the run passed. */
export function readFailedRelease(env: Env): FailedRelease {
  const context = runContext(env);
  const url = required(env, "RELEASE_URL");
  if (!url.startsWith(`${context.repoUrl}/releases/`)) {
    throw new InputError(`RELEASE_URL is not a release of ${context.repo}.`);
  }
  return { context, tag: required(env, "RELEASE_TAG"), name: env["RELEASE_NAME"] ?? "", url };
}

export function readRelease(env: Env): Release {
  const { context: run, tag, name, url } = readFailedRelease(env);
  if (!TAG.test(tag)) {
    throw new InputError(`RELEASE_TAG is "${tag}", not a release tag such as 0.9.17.`);
  }
  // The run's ref is the tag; check-release passed, so the tagged commit is on main.
  const context = { ...run, branch: MAIN };
  return {
    context,
    tag,
    name,
    url,
    prerelease: readBoolean(env, "RELEASE_PRERELEASE"),
    indexDigest: matching(env, "INDEX_DIGEST", DIGEST),
  };
}

export function readJobs(env: Env): JobOutcome[] {
  return RELEASE_JOBS.map((job) => ({
    name: job.name,
    result: jobResult(env, job.variable),
    stopped: job.stopped,
  }));
}

/** The announcement when every job passed; the alert that the release failed otherwise. */
export function buildMessage(env: Env): Message {
  const jobs = readJobs(env);
  const common = {
    secretName: SECRET_NAME,
    notConfigured:
      `${SECRET_NAME} is not set on this repository, so the release's outcome was not ` +
      "posted. Add the secret to post it.",
  };
  if (jobs.every((job) => job.result === "success")) {
    return {
      ...common,
      payload: buildReleasePayload(readRelease(env)),
      what: "the release announcement",
    };
  }
  return {
    ...common,
    payload: buildFailurePayload(readFailedRelease(env), jobs),
    what: "that the release failed",
  };
}

/** Builds the announcement or the alert and posts it. Returns the exit code. */
export async function main(io: Io): Promise<number> {
  return runStep(io, async () => buildMessage(io.env));
}

if (import.meta.main) {
  process.exitCode = await main(processIo());
}
