#!/usr/bin/env python3
"""Write the JSON payload notify-slack.yml posts to the Slack webhook.

Inputs come from the environment, as the workflow step passes them: SUBJECT, STATUS, SUMMARY,
DETAILS_URL, MESSAGE and RUN_URL. A non-empty MESSAGE is a complete message the caller already
escaped, and it is sent as-is. Otherwise the payload is one line,
`permitio/PDP <subject>: <label>. <summary>. <url>`, with the caller's text escaped for Slack.

Exits 1 with an ::error:: annotation, and writes nothing, when STATUS is not ok, warn or fail, when
the link is not an http(s) URL, or when a variable the step always sets is missing.
"""

import argparse
import json
import os
import sys
from pathlib import Path

LABELS = {"ok": "clean", "warn": "needs attention", "fail": "failed"}
REQUIRED = ("SUBJECT", "STATUS", "SUMMARY", "MESSAGE", "RUN_URL")


class InputError(Exception):
    """An input the notice cannot be built from; the message is the annotation text."""


def slack_escape(text: str) -> str:
    """Escape text for Slack mrkdwn; JSON escaping is a separate problem the encoder solves.

    `&` goes first, or the entities written for `<` and `>` would be escaped again and render
    literally. Escaping `<` and `>` also neutralises `<!channel>`-style mention tokens and stops the
    text from opening or closing a `<url|label>` link. Slack has no entity for the link's `|`
    separator, so it becomes a box-drawing lookalike (U+2502).
    """
    text = text.replace("&", "&amp;")
    text = text.replace("<", "&lt;")
    text = text.replace(">", "&gt;")
    return text.replace("|", "│")


def escape_url(url: str) -> str:
    """Escape a link target for Slack.

    `<`, `>` and `|` would end a Slack link, so they are percent-encoded first; only then does `&`
    become its entity.
    """
    url = url.replace("<", "%3C")
    url = url.replace(">", "%3E")
    url = url.replace("|", "%7C")
    return url.replace("&", "&amp;")


def notice(*, subject: str, status: str, summary: str, url: str) -> str:
    """Render the one-line notice.

    Args:
        subject: What the notice is about; untrusted text.
        status: ok, warn or fail.
        summary: The caller's message body; untrusted text.
        url: The http(s) link the notice ends with.

    Returns:
        The escaped line.

    Raises:
        InputError: `status` is not a known outcome, or `url` is not an http(s) URL.
    """
    label = LABELS.get(status)
    if label is None:
        msg = f"notify-slack: status must be one of ok|warn|fail, got '{status}'."
        raise InputError(msg)
    if not url.startswith(("http://", "https://")):
        msg = f"notify-slack: details_url must be an http(s) URL, got '{url}'."
        raise InputError(msg)
    # Trailing newlines are dropped, and then one full stop, so a summary that already ends a
    # sentence does not produce "..".
    summary_text = slack_escape(summary).rstrip("\n").removesuffix(".")
    subject_text = slack_escape(subject).rstrip("\n")
    return f"permitio/PDP {subject_text}: {label}. {summary_text}. {escape_url(url)}"


def payload_text(env: dict[str, str]) -> str:
    """Return the text to post, from the step's environment.

    Raises:
        InputError: a variable the step always sets is missing, or `notice` rejects an input.
    """
    missing = [name for name in REQUIRED if name not in env]
    if missing:
        msg = f"notify-slack: {', '.join(missing)} not set; the workflow step passes every input."
        raise InputError(msg)
    if env["MESSAGE"]:
        return env["MESSAGE"]
    return notice(
        subject=env["SUBJECT"],
        status=env["STATUS"],
        summary=env["SUMMARY"],
        url=env.get("DETAILS_URL") or env["RUN_URL"],
    )


def main(argv: list[str] | None = None) -> int:
    """Write the payload file.

    Args:
        argv: The command-line arguments; None reads sys.argv.

    Returns:
        0 once the payload is written, 1 on an input it cannot use.
    """
    ap = argparse.ArgumentParser(description="Write the Slack payload notify-slack.yml posts.")
    ap.add_argument("--out", type=Path, required=True, help="Write the JSON payload here.")
    args = ap.parse_args(argv)
    try:
        text = payload_text(dict(os.environ))
    except InputError as err:
        print(f"::error::{err}", file=sys.stderr)
        return 1
    args.out.write_text(json.dumps({"text": text}, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
