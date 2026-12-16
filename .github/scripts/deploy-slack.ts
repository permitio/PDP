// Posts the production redeploy's outcome to the R&D channel: the notify-deploy job of
// .github/workflows/release.yml runs `node .github/scripts/deploy-slack.ts` once
// update-pdp-api-ecs-service has ended, on a stable release whose redeploy ran, and posts
// through slack.ts.
// - When the redeploy passed, ECS started a new deployment of the PDP fleet's service, which
//   the release's image, permitio/pdp-v2:<tag>, is published and verified for.
// - Otherwise the redeploy failed, or was cancelled or timed out. The alert names the tag,
//   says that the image is published but the fleet may not have been redeployed, and links
//   the run.
// The release's own outcome is release-slack.ts's message, from the notify job.
//
// Input, through the environment:
// - PERMITIO_RND_SLACK_WEBHOOK_URL: the R&D channel's incoming webhook,
//   https://hooks.slack.com/services/... When it is not set, slack.ts's runStep fails the
//   step on the upstream repository, and skips the post with a notice on a fork.
// - DEPLOY_RESULT: the result of update-pdp-api-ecs-service. `skipped` is refused: the job
//   does not run when the redeploy did not.
// - RELEASE_TAG: the release event's tag.
// - GITHUB_SERVER_URL, GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_SHA, GITHUB_REF_NAME and
//   GITHUB_EVENT_NAME come from the runner.
//
// Exit codes: 0 posted, or no webhook on a fork (a notice); 1 Slack did not take the
// message, PERMITIO_RND_SLACK_WEBHOOK_URL is not a Slack webhook, or it is not set on the
// upstream repository; 2 an input is missing or invalid. On 1 or 2 the workflow's next step
// posts that the release workflow failed, and how the redeploy ended, without this script.
// No job needs notify-deploy, so none of these can undo the redeploy.

import { TAG } from "./release-slack.ts";
import {
  codeSpan,
  contextBlock,
  ended,
  type Env,
  header,
  InputError,
  type Io,
  type JobResult,
  jobResult,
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
const DEPLOY_JOB = "update-pdp-api-ecs-service";
const MAIN = "main";

export interface Deploy {
  readonly context: RunContext;
  readonly tag: string;
  /** How update-pdp-api-ecs-service ended; never `skipped`. */
  readonly result: Exclude<JobResult, "skipped">;
}

/** How the redeploy ended, in words: "passed", "failed", "was cancelled or timed out". */
export function deployEnded(result: Deploy["result"]): string {
  // GitHub cancels a job that runs past its timeout-minutes.
  return result === "cancelled" ? `${ended(result)} or timed out` : ended(result);
}

export function buildDeployPayload(deploy: Deploy): SlackPayload {
  const image = codeSpan(`${IMAGE}:${deploy.tag}`);
  const how = deployEnded(deploy.result);
  if (deploy.result === "success") {
    return {
      text: `:white_check_mark: The production redeploy of ${image} passed.`,
      blocks: [
        section(
          `:white_check_mark: *The production redeploy of ${image} passed*: ECS started a ` +
            "new deployment of the PDP fleet's service.",
        ),
        contextBlock(deploy.context),
      ],
      unfurl_links: false,
      unfurl_media: false,
    };
  }
  return {
    text: `:x: The production redeploy of ${image} ${how}.`,
    blocks: [
      header(`:x: Production redeploy ${how}: ${IMAGE}:${deploy.tag}`),
      section(
        `*The production redeploy of ${image} ${how}*. The image is on Docker Hub, ` +
          `${codeSpan("latest")} points to it and its attestations verified, but ECS may not ` +
          "have started a new deployment of the PDP fleet's service. Read the run, then " +
          `re-run ${DEPLOY_JOB}.`,
      ),
      contextBlock(deploy.context),
    ],
    unfurl_links: false,
    unfurl_media: false,
  };
}

export function readDeploy(env: Env): Deploy {
  const result = jobResult(env, "DEPLOY_RESULT");
  if (result === "skipped") {
    throw new InputError(
      `DEPLOY_RESULT is "skipped": notify-deploy runs only when ${DEPLOY_JOB} ran.`,
    );
  }
  const tag = required(env, "RELEASE_TAG");
  if (!TAG.test(tag)) {
    throw new InputError(`RELEASE_TAG is "${tag}", not a release tag such as 0.9.17.`);
  }
  // The run's ref is the tag. The redeploy runs only after check-release passed, so the
  // tagged commit is on main.
  const context = { ...runContext(env), branch: MAIN };
  return { context, tag, result };
}

/** The notice that the redeploy passed, or the alert that it did not. */
export function buildMessage(env: Env): Message {
  const deploy = readDeploy(env);
  return {
    payload: buildDeployPayload(deploy),
    what: `that the production redeploy ${deployEnded(deploy.result)}`,
    secretName: SECRET_NAME,
    notConfigured:
      `${SECRET_NAME} is not set on this repository, so the production redeploy's outcome ` +
      "was not posted. Add the secret to post it.",
  };
}

/** Builds the notice or the alert and posts it. Returns the exit code. */
export async function main(io: Io): Promise<number> {
  return runStep(io, async () => buildMessage(io.env));
}

if (import.meta.main) {
  process.exitCode = await main(processIo());
}
