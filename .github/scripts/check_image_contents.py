#!/usr/bin/env python3
"""Fail when the PDP image holds anything under /app or /config that it should not ship.

The Dockerfile's final stage copies named paths, and .dockerignore keeps tests, fixtures, keys
and env files out of the build context. Nothing checked the result: one edit to .dockerignore
would ship horizon/tests, its fixtures and the PEM file among them, and every gate would stay
green. This reads the image's file list on stdin and fails on:

- a path under app/ or config/ that the allowlist below does not name;
- a test, fixture, key, env file or git metadata anywhere under them, app/horizon included;
- a path the image must hold that is not there, so an empty or cut-short list never passes.

List the image with `docker create`, which runs nothing, so one runner lists every platform:

    container="$(docker create --platform linux/arm64 permitio/pdp-v2:next)"
    docker export "$container" | tar -t | python3 .github/scripts/check_image_contents.py

Exit codes: 0 when the image passes, 1 when it does not, 2 when there is no list to check.
"""

import argparse
import sys
from collections.abc import Iterable
from fnmatch import fnmatchcase

EXIT_PROBLEMS = 1
EXIT_UNREADABLE = 2

# The directories the image's own files live in (the Dockerfile's final stage). Everything else
# comes from the base image and the locked Python packages, and is not checked here.
ROOTS = frozenset({"app", "config"})
# Paths the image must hold: the PDP and OPA binaries, the Python application, the version file
# and Kong's routes.
REQUIRED = frozenset(
    {"app/pdp", "app/bin/opa", "app/horizon", "app/permit_pdp_version", "config/kong_routes.json"}
)
# Directories that hold nothing but the paths above. The PDP writes its offline backup to
# app/backup at runtime, so the image ships it empty.
DIRECTORIES = frozenset({"app", "app/bin", "app/backup", "config"})
# Trees that ship whole, less what DENIED matches.
TREES = ("app/horizon",)
# Names that never ship, at any depth: tests and their fixtures, keys, env files and git
# metadata. Matched case-sensitively against each path component.
DENIED = ("tests", "fixtures", "test_*.py", "*.pem", "*.key", ".env*", ".git")


class ListingUnreadableError(Exception):
    """The image's file list is empty: there is nothing to check."""


def read_listing(text: str) -> list[str]:
    """Read the paths `tar -t` printed for an image.

    Args:
        text: What `docker export <container> | tar -t` printed.

    Returns:
        Each listed path relative to the image root, without a leading `./` or `/` or a
        trailing `/`, in listing order.

    Raises:
        ListingUnreadableError: The text lists no path.
    """
    entries = [_relative(line) for line in text.splitlines()]
    entries = [entry for entry in entries if entry]
    if not entries:
        msg = "The image's file list is empty: docker export or tar produced nothing to check."
        raise ListingUnreadableError(msg)
    return entries


def _relative(line: str) -> str:
    """One `tar -t` line as a path relative to the image root; the root itself is ''."""
    return "/".join(part for part in line.split("/") if part not in {"", "."})


def shipped(entries: Iterable[str]) -> set[str]:
    """The listed paths under ROOTS, with every directory above them.

    Args:
        entries: Paths from :func:`read_listing`.

    Returns:
        Each path under app/ or config/, and each of its parent directories, whether or not
        the listing names the directory itself.
    """
    paths: set[str] = set()
    for entry in entries:
        parts = entry.split("/")
        if parts[0] in ROOTS:
            paths.update("/".join(parts[:depth]) for depth in range(1, len(parts) + 1))
    return paths


def _refusal(path: str) -> str | None:
    """Why the image must not ship `path`, or None when the allowlist names it."""
    name = path.rpartition("/")[2]
    pattern = next((pattern for pattern in DENIED if fnmatchcase(name, pattern)), None)
    if pattern is not None:
        return (
            f"{path} is in the image, and `{pattern}` matches tests, fixtures, keys, env files "
            "or git metadata, which never ship. Keep it out of the build context in "
            ".dockerignore, or out of the Dockerfile's COPY."
        )
    if path in REQUIRED or path in DIRECTORIES:
        return None
    if any(path.startswith(f"{tree}/") for tree in TREES):
        return None
    return (
        f"{path} is in the image but not on its allowlist. If the image needs it, add it to "
        "REQUIRED, DIRECTORIES or TREES in .github/scripts/check_image_contents.py; otherwise "
        "keep it out of the Dockerfile's final stage."
    )


def problems(paths: set[str]) -> list[str]:
    """Everything wrong with what the image ships under app/ and config/.

    Args:
        paths: The image's paths there, from :func:`shipped`.

    Returns:
        One message per problem; empty when the image passes. A directory that must not ship
        is reported once, not once for each path in it.
    """
    found: list[str] = []
    refused: set[str] = set()
    # Sorted, so a directory comes before everything in it.
    for path in sorted(paths):
        if path.rpartition("/")[0] in refused:
            refused.add(path)
            continue
        refusal = _refusal(path)
        if refusal is not None:
            refused.add(path)
            found.append(refusal)
    found += [
        f"{path} is not in the image. The Dockerfile's final stage puts it there, so the image "
        "is broken or the listing was cut short. If the image no longer needs it, remove it "
        "from REQUIRED in .github/scripts/check_image_contents.py."
        for path in sorted(REQUIRED - paths)
    ]
    return found


def _escape(message: str) -> str:
    """Escape a workflow-command message: paths come from the image under test."""
    return message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main(argv: list[str] | None = None) -> int:
    """Check the image file list on stdin and print the verdict.

    Args:
        argv: The command-line arguments; None reads sys.argv. The script takes none.

    Returns:
        0 when the image passes, :data:`EXIT_PROBLEMS` when it ships something it should not
        or lacks a path it needs, :data:`EXIT_UNREADABLE` when the list is empty.
    """
    argparse.ArgumentParser(
        description="Read `docker export <container> | tar -t` on stdin and fail when the PDP "
        "image ships files it should not."
    ).parse_args(argv)
    # tar prints names as the archive stores them, which need not be UTF-8: a byte that is not
    # prints as its \x escape instead of stopping the check.
    text = sys.stdin.buffer.read().decode("utf-8", errors="backslashreplace")
    try:
        entries = read_listing(text)
    except ListingUnreadableError as exc:
        print(f"::error title=image contents unreadable::{_escape(str(exc))}")
        return EXIT_UNREADABLE
    paths = shipped(entries)
    found = problems(paths)
    for problem in found:
        print(f"::error title=image contents::{_escape(problem)}")
    print(f"image contents: {len(paths)} path(s) under /app and /config, {len(found)} problem(s).")
    return EXIT_PROBLEMS if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
