ARG OPA_BUILD=permit
# RUST BUILD STAGE -----------------------------------
# Build the Rust PDP binary for all targets
# ----------------------------------------------------
# BIG thanks to
# - https://medium.com/@vladkens/fast-multi-arch-docker-build-for-rust-projects-a7db42f3adde
# - https://stackoverflow.com/questions/70561544/rust-openssl-could-not-find-directory-of-openssl-installation
# couldn't get this to work without the help of those two sources
# (1) this stage will be run always on current arch
# zigbuild & Cargo targets added

# Keep this stage free of COPY/ADD. CI caches every layer of it (tests.yml, "Cache
# the rust_chef stage") in a cache that every ref, forks included, can restore, so
# nothing from the build context may enter it.
FROM --platform=$BUILDPLATFORM rust:1.100-alpine@sha256:b8769b1979dc43609b76fbdedeef1cf9eab05958d18dea18cf8a73e6f50a4ba8 AS rust_chef
WORKDIR /app
ENV PKGCONFIG_SYSROOTDIR=/
RUN apk add --no-cache musl-dev openssl-dev zig pkgconf perl make

# Cache cargo installations
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo install --locked cargo-zigbuild@0.24.1 cargo-chef@0.1.78
RUN rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
# `COPY . .` below brings in rust-toolchain.toml, whose rustfmt and clippy (for CI) this
# minimal-profile image lacks, so rustup would download them on the first cargo call. With
# auto-install off it builds with the installed Rust, and fails with "toolchain ... is not
# installed" when the file names a Rust version this image does not ship.
ENV RUSTUP_AUTO_INSTALL=0

# (2) nothing changed
FROM rust_chef AS rust_planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# (3) building project deps: need to specify all targets; zigbuild used
FROM rust_chef AS rust_builder
COPY --from=rust_planner /app/recipe.json recipe.json
ENV OPENSSL_DIR=/usr
# Enable incremental compilation and use cache mounts
ENV CARGO_INCREMENTAL=1
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/app/target \
    cargo chef cook --recipe-path recipe.json --release --zigbuild --locked \
    --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl

# (4) actual project build for all targets
# binary renamed to easier copy in runtime stage
COPY . .
# Use cache mounts for incremental builds - this is the key optimization!
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/app/target \
    cargo zigbuild -r --locked --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl && \
    mkdir -p /app/linux/arm64/ && \
    mkdir -p /app/linux/amd64/ && \
    cp target/aarch64-unknown-linux-musl/release/pdp-server /app/linux/arm64/pdp && \
    cp target/x86_64-unknown-linux-musl/release/pdp-server /app/linux/amd64/pdp


# OPA BUILD STAGE -----------------------------------
# Build OPA from source or download precompiled binary
# ---------------------------------------------------
# Go 1.27 builder. It first moved to 1.26 (from golang:1.25-bookworm) AHEAD of permit-opa
# raising its `go` directive to 1.26 (permitio/permit-opa#52). That move is forced by
# golang.org/x/crypto >= 0.56.0 - the version that clears CVE-2026-78662 /
# CVE-2026-56855 (x/crypto/ssh) - whose own go.mod declares `go 1.26.0`. The permit-opa
# commit pinned in tests.yml/release.yml includes it, so the permit build no longer needs
# those two waivers; the vanilla download carries upstream OPA's own x/crypto. With
# GOTOOLCHAIN=local (set below; the official golang images set it too) an older builder
# facing a newer `go` directive does not fetch a toolchain, it hard-fails:
#
#   go: go.mod requires go >= 1.26.0 (running go 1.25.x; GOTOOLCHAIN=local)
#
# tests.yml and release.yml check permit-opa out at a pinned commit (the `ref:` of
# their permit-opa checkout), so which permit-opa ships changes only in a PDP commit
# that moves that pin, and a release or `v*` hotfix builds the pin its own commit
# carries. Moving the pin to a permit-opa commit whose `go` directive this builder
# cannot compile fails that PR's build-pdp-image job, not a later release. Commits from
# before the pin still take permit-opa `main`: a release or hotfix cut from one builds
# whatever permit-opa main is that day, and one cut from v0.9.15 or older (a
# golang:1.25 builder) fails in this stage, since permit-opa#52 is merged. Cut releases and
# hotfixes from a commit that has the pin.
#
# What changes in /app/bin/opa: changes that come with the builder's toolchain land with
# it (e.g. the Green Tea GC, on by default since 1.26). GODEBUG-gated defaults do not:
# they follow permit-opa's go.mod at the pinned commit (after permit-opa#52, a
# `godebug default=go1.25` line).
# The binary is CGO_ENABLED=0 (below), so the builder's glibc does not reach the image.
#
# The FROM line pins the patch tag and its digest, so a rebuild of the same commit gets the
# same toolchain. The `docker` entry in .github/dependabot.yml moves tag and digest together
# daily, so a Go security release (go1.27.6 and later) arrives as a reviewable PR instead of
# silently on the next build. The exception is a release that the floor check below must
# require: the tag and digest then move by hand, in the same commit as the floor, because
# the old ones would fail the new floor. From then on the floor fails the build if a later
# FROM edit (a revert, an older digest, an unpinned tag) lands a toolchain below it
# (go1.27.5).
#
# This stage pins nothing beyond that floor, and that is a statement about THIS builder
# only. permit-opa builds its own artifacts (its own Dockerfile and release workflow)
# with its own toolchain policy: permit-opa#51 pinned its release toolchain and #52
# moved its image onto this floor. Read permit-opa's own tree for what it does today.
#
# Auditability: the toolchain is recorded in the binary's build info, survives `-s -w`,
# and is readable with `go version` on an extracted copy - extracted, because the
# runtime base is python:3.13.18-alpine3.23 and ships no Go. That is an after-the-fact
# audit, not a gate. The gates are the Docker Scout and Trivy scans in tests.yml and
# release.yml, and scheduled-security-scan.yml re-scans published tags (PER-15358).
#
# The floor is go1.27.5, the first 1.27 release without four denial-of-service bugs that
# Docker Scout rates HIGH: media type parsing in net/http and mime/multipart
# (GO-2026-7037 / CVE-2026-97048), unused errors kept by encoding/json
# (GO-2026-7038 / CVE-2026-97050), IDNA processing in net/http
# (GO-2026-7051 / CVE-2026-97044) and many trailers through httputil.ReverseProxy
# (GO-2026-7052 / CVE-2026-97047). OPA parses HTTP requests and JSON bodies on 8181, so the
# permit build needs them. Before it the floor was go1.27.4, the first 1.27 release whose
# net/http cannot be made to crash an HTTP/1 server through the MaxBytesReader header race
# (GO-2026-6859 / CVE-2026-97054); go1.27.3 before that.
# 1.27.2 carried the standard-library fixes for CVE-2026-56857,
# CVE-2026-78663 and the other stdlib CVEs Docker Scout reported against 1.27.1; 1.27.3 adds
# a crypto/x509 deny list that rejects any chain through the eight eMudhra intermediates
# whose private keys are recoverable (CVE-2026-111943, PER-17672). OPA verifies against the
# image's Alpine bundle, which no longer holds their root (check_trust_store.py gates it),
# so the deny list is a second layer, not the fix - and only for the permit build, which is
# compiled here: OPA_BUILD=vanilla ships upstream's binary, built with upstream's Go, and
# relies on the Alpine bundle alone. The RUN below fails the build on anything older
# (e.g. a FROM edit that lands an older toolchain).
# It prints the version it accepted, but it is a GATE, not a record: a local
# build can serve it from cache until the pinned digest moves. (CI exports no
# opa_build layers, so there it re-runs every build.) The compile RUN
# below echoes the toolchain too, and that one is reliable: `COPY custom* /custom` sees
# a tarball the workflow regenerates every run, so the stage re-executes from that COPY
# on and the echo is always in the log of the build that produced the binary.
#
# The stage runs on the BUILD host's architecture and cross-compiles for $TARGETARCH
# (pure Go, CGO_ENABLED=0), so release.yml's arm64 leg compiles natively instead of
# under QEMU. That is also why the vanilla download below keys on $TARGETARCH, not
# `uname -m`.
#
# KEEP THE SHAPE OF THE FROM LINE: permit-opa's `pdp-builder` check (permit-opa#52)
# fetches this Dockerfile from main and greps this line for a literal
# `golang:<major>.<minor>` on a line ending in `AS opa_build` (a `-bookworm@sha256:...`
# suffix after it is fine; its regex allows one). Setting the version from
# an ARG, splitting the FROM across lines or renaming the stage turns permit-opa's CI
# red with "cannot compare go.mod's directive" - which is a fail-closed by design, but
# it will look like an unrelated repo breaking for no reason.
FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS opa_build
ENV GOTOOLCHAIN=local
RUN v=$(go env GOVERSION) && \
    [ "$(printf '%s\n' go1.27.5 "$v" | sort -V | head -n1)" = go1.27.5 ] || \
    { echo "opa_build: $v is below the go1.27.5 floor (net/http, encoding/json and httputil denial of service, GO-2026-7037/7038/7051/7052; MaxBytesReader crash from 1.27.4, GO-2026-6859; eMudhra deny list from 1.27.3, CVE-2026-111943)"; exit 1; } && \
    echo "opa_build: building with $v"

COPY custom* /custom

# OPA_BUILD (declared before the first FROM) picks BOTH the binary built here and the
# plugin config set in main-${OPA_BUILD} below, so the two cannot disagree:
#   permit  (default) - compile permit-opa from custom/custom_opa.tar.gz, which must
#                       exist (the workflows and build_opal_bundle.sh create it)
#   vanilla           - download upstream OPA ${OPA_VERSION}, checked against the
#                       sha256 below. Bump the version and both sums together; the
#                       sums are https://openpolicyagent.org/downloads/v<version>/opa_linux_<arch>_static.sha256
ARG OPA_BUILD
ARG TARGETARCH
ARG OPA_VERSION=1.23.3
ARG OPA_SHA256_amd64=eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c
ARG OPA_SHA256_arm64=74ebcc877967025eefbf609436ae620470ddb6a504547d577b717c5610fc85c5

# Fix for ARM64 compatibility issue (#289): Build fully static binary to avoid dynamic linking issues
# Problem: Dynamic linking creates dependencies on system libc (glibc), but Alpine Linux uses musl libc
# Result: Binary fails with "/lib/ld-musl-aarch64.so.1: /app/bin/opa: Not a valid dynamic program"
# Solution: Build a truly static binary with no external libc dependencies
# - CGO_ENABLED=0: Disables CGO to ensure pure Go compilation (eliminates glibc dependency)
# - -tags netgo: Uses pure Go network stack instead of C-based libc resolver
# - -s -w: Strips debug info and symbol table to reduce binary size
# - -extldflags=-static: Ensures static linking if CGO were enabled (defense in depth)
# No `-a`: with CGO_ENABLED=0 it adds nothing to the above, and it would bypass the
# go-build cache mount below by recompiling every package, stdlib included.

# Use BuildKit cache mounts for Go modules and build cache for MUCH faster incremental builds
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    case "$OPA_BUILD" in \
  permit) \
    [ -f /custom/custom_opa.tar.gz ] || \
      { echo "opa_build: OPA_BUILD=permit needs custom/custom_opa.tar.gz (run build_opal_bundle.sh without PDP_VANILLA=true, or build with --build-arg OPA_BUILD=vanilla)"; exit 1; } && \
    cd /custom && \
    tar xzf custom_opa.tar.gz && \
    # This RUN never comes from cache - `COPY custom* /custom` above sees a tarball the
    # workflow regenerates every build - so this echo is the toolchain record for THIS
    # build. The floor check above is the gate, and may read CACHED locally.
    echo "opa_build: compiling permit-opa with $(go env GOVERSION) for linux/$TARGETARCH" && \
    # permit-opa moved its main package from the repo root to ./cmd/opa
    # (cmd/ + pkg/ layout); build whichever location the tarball provides
    if [ -d cmd/opa ]; then main_pkg=./cmd/opa; else main_pkg=.; fi && \
    CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -extldflags=-static" -tags netgo -installsuffix netgo -o /opa $main_pkg && \
    rm -rf /custom ;; \
  vanilla) \
    case "$TARGETARCH" in \
      amd64) sum=$OPA_SHA256_amd64 ;; \
      arm64) sum=$OPA_SHA256_arm64 ;; \
      *) echo "opa_build: no OPA checksum for '$TARGETARCH'"; exit 1 ;; \
    esac && \
    curl --fail --show-error --silent --location -o /opa \
      "https://openpolicyagent.org/downloads/v${OPA_VERSION}/opa_linux_${TARGETARCH}_static" && \
    echo "$sum  /opa" | sha256sum -c - ;; \
  *) echo "opa_build: OPA_BUILD must be permit or vanilla, got '$OPA_BUILD'"; exit 1 ;; \
    esac

# MAIN IMAGE ----------------------------------------
# Main image setup (optimized)
# ---------------------------------------------------
# Python 3.13 (>= 3.13.18 since PER-17853; see the floor in the apk layer) on Alpine 3.23.
# Moved off python:3.10-alpine3.22 to clear four CPython CVEs that CPE-based scanners raise
# against the 3.10 interpreter (PER-15358):
#   CVE-2026-6019  (http.cookies Morsel.js_output escaping) - fixed in 3.13.14
#   CVE-2026-7210  (expat hash-flooding entropy)            - fixed in 3.13.14 AND needs
#                                                             libexpat >= 2.8.0; this image
#                                                             ships expat 2.8.1
#   CVE-2023-36632 (email.utils.parseaddr recursion)        - DISPUTED by PSF and never
#                                                             fixed, but its CPE range is
#                                                             < 3.11.4, so 3.13 is out of it
# PSF fixed these only on the 3.13/3.14/3.15 branches - there is no 3.10/3.11/3.12 backport -
# so the vulnerable code really was present in 3.10.20 and an upgrade was the only fix.
# CVE-2026-15308 (html.parser CPU-exhaustion DoS) is now cleared too: it was waived here as
# unreachable while it was patched only in 3.15.0b4, but CPython backported the fix and it
# landed in 3.13.15 (also 3.14.7), so the waiver has been REMOVED from
# .docker/scout/pdp-v2.vex.json. The floor is now 3.13.18 / 3.14.10 (PER-17853):
# CVE-2026-19445 (critical, SSL sni_callback use-after-free) and nine more are fixed in
# 3.13.16 / 3.14.8, and CVE-2026-114583 (tarfile tar_filter bypass through an empty-named
# symlink), CVE-2026-115557 (ssl: distrust compromised intermediate certificates) and
# CVE-2026-12345 (tempfile.TemporaryDirectory cleanup race) in 3.13.18 / 3.14.10.
# Do not drop below the patched floor for whichever branch the base resolves to. The apk
# layer below enforces exactly that, per branch - a flat `>= (3,13,18)` would pass 3.14.0
# through 3.14.9, which still lack the fixes - and fails on a branch it has no floor for
# (3.15.0 and 3.15.1 are affected too), so a move to another branch must set its floor on
# purpose. Scout and Trivy do not report interpreter CVEs, so this check is what stops a
# digest rollback to an older 3.13 build.
#
# Removing the CVE-2026-15308 waiver is NOT what enforces it. Scout indexes the interpreter
# - `docker scout sbom` reports `pkg:generic/python@3.13.15` for this base - but it does not
# match CPython advisories against it the way a CPE-based scanner does (see the NOTE in
# tests.yml). The gate no longer skips releases - this change removes that condition - but
# that closes a COVERAGE gap, not this one: catching a stale interpreter through a scanner
# still needs a CPE-based one, which neither gate is. The plain reason the waiver could go
# is simply that 3.13.15 carries the fix.
#
# The check imports the C extension modules DIRECTLY - `_ssl`, `_hashlib`, `_decimal` and
# friends rather than `ssl`, `hashlib`, `decimal` - and that is the point, not decoration.
# `sys` is a builtin, so `import sys` alone loads no extension modules at all and a
# version-only check would pass on an interpreter whose lib-dynload is unresolvable. But
# the public wrappers are not reliable either: decimal.py and hashlib.py both fall back
# silently to pure Python when their .so is missing, so importing them detects nothing,
# while ssl/zlib/lzma/bz2/ctypes/pyexpat do propagate. Importing the underscore modules
# removes that asymmetry. Between them these nine cover libssl, libcrypto, libz, liblzma,
# libbz2, libffi, libuuid and lib-dynload itself - i.e. the `so:` deps the .python-rundeps
# rework above could strip if its `grep '^so:'` list ever comes back short. Deliberately
# NOT extended to readline/_curses/_gdbm: they guard libs the PDP never uses, and `_gdbm`
# is absent from some perfectly good CPython builds, so requiring it would fail the build
# for no security reason.
#
# It uses sys.exit rather than `assert`, which -O / PYTHONOPTIMIZE strips. A cached `main`
# layer skips the check, but a cache hit implies an unchanged parent and so an unchanged
# base digest, so the floor still holds; both workflows pass `no-cache-filters: main`
# regardless. Note the check runs in this apk layer, before the `.build-deps` install and
# removal around the uv install further down - so it proves the interpreter survived the
# sqlite surgery, not that it survives every later package mutation.
#
# The patch version USED to float (see the previous python:3.10-alpine3.22 base and the
# rebuild-picks-it-up posture in PER-15532). It no longer does - the digest below carries
# 3.13.18 - because "a rebuild will pick it up" only holds if something rebuilds. See the
# pinning note below.
#
# The tag names the patch version (3.13.18-alpine3.23, not 3.13-alpine3.23) since PER-17853.
# Dependabot never bumped the 3.13.15 digest while the interpreter collected ten CVEs
# (CVE-2026-19445 among them): the updater offers the highest tag of the same shape, so its
# only python PRs were 3.14 moves nobody could merge (#391, #392), and the 7-day cooldown -
# which dates every candidate tag, and digest-only refreshes, by Docker Hub's last push -
# restarts whenever upstream re-pushes a tag in place, which it does for patch tags too.
# What changes the outcome is .github/dependabot.yml's ignore of python minor and major
# updates: the next 3.13 patch is now a candidate. The cooldown still applies to it, so do
# not rely on Dependabot alone for interpreter CVEs. Only a CPE-based scanner (Grype, for
# example) reports them; Scout and Trivy do not (see the NOTE in tests.yml). The floor in the
# apk layer below is the build-time check.
#
# Python 3.10 also reaches end of life in October 2026, so this move was due regardless.
# Base images are pinned by DIGEST, and Dependabot's docker ecosystem
# (.github/dependabot.yml, daily) bumps them. The digest is the manifest-LIST digest, so
# multi-arch is preserved - `docker buildx imagetools inspect <tag>` reports it, and
# pinning a per-arch digest instead would break the linux/amd64 + linux/arm64 build.
#
# Why pin at all, when floating the tag sounds strictly fresher: upstream rebuilds these
# tags IN PLACE. `python:3.13.18-alpine3.23` can silently gain a new digest with patched
# OpenSSL, and because the tag string never changes there is nothing for anyone - human
# or bot - to notice. A floating tag is only fresh at the instant of a build, and nothing
# triggers builds. Pinning inverts that: the drift arrives as a digest-bump PR that CI
# validates before it ships (PER-15358).
#
# Do NOT hand-edit these digests to chase a CVE. Let the Dependabot PR do it, so the
# change is reviewed and tested. `apk upgrade` still floats the Alpine package set at
# build time, so pinning costs no package freshness on a rebuild - only the base layer
# becomes deterministic.
#
# uv installs the locked Python dependencies in the main stage below. It is mounted from this
# stage for that one RUN, never copied, so it does not ship. Digest-pinned, and bumped by the
# same Dependabot `docker` entry as the other base images.
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.13.18-alpine3.23@sha256:bf88c40985006a79ca25458159a4da1dffc457f9ae234e948b2d6df56ca5ebd2 AS main

WORKDIR /app

# Create necessary user and group in a single step
RUN addgroup -S permit -g 1001 && \
    adduser -S -s /bin/bash -u 1000 -G permit -h /home/permit permit

# Create backup directory with permissions
RUN mkdir -p /app/backup && chmod -R 777 /app/backup

# Install runtime libraries and remove sqlite-libs.
# The ca-certificates floors are the eMudhra fix (CVE-2026-111943, PER-17672). The pinned base
# ships 20260909-r0; the floor makes this RUN install 20261020-r0 from the live index, or fail
# with a version error when the mirror lacks it. A cached copy of this layer cannot predate the
# floor, which is part of the instruction. check_trust_store.py stays as the gate on what the
# stores actually hold: a release that still ships a key, or a file added by something else.
# Build deps (build-base, *-dev) are installed and removed in the Python dependency
# layer to avoid persisting binutils CVEs (CVE-2025-69649, CVE-2025-69650).
#
# `apk upgrade` here is the ONLY thing that keeps the OS package set current, and it is
# only as fresh as the build that ran it: a published tag keeps the libcrypto3/libssl3 and
# util-linux versions current on its build day. When Alpine later publishes fixes, a scan
# of the UNCHANGED tag reports CVEs that are not source defects at all - this Dockerfile is
# already correct, and a rebuild with no edits clears them. See PER-15358.
#
# Two consequences, both load-bearing:
#   1. Builds MUST NOT serve this layer from cache. tests.yml uses `cache-from: type=gha`,
#      and the cache key is this instruction text plus the parent layer - so a build months
#      later could replay a months-old apk layer and scan packages upstream has since
#      patched. tests.yml therefore passes `no-cache-filters: main` to force that stage to
#      re-resolve on every build. release.yml reads no cache at all, and passes the same
#      filter so a cache added there later still cannot serve this stage. The release
#      itself is scanned per platform from the exact archive it then publishes
#      (release.yml, scan-pdp-release), so what ships is what was scanned (PER-15358).
#   2. A tag that is never rebuilt rots on its own, and no build-time gate can catch that:
#      a gate can only see the CVEs known on the day it ran, whatever events it runs on.
#      Detecting drift therefore REQUIRES re-scanning the PUBLISHED tags on a schedule.
#      .github/workflows/scheduled-security-scan.yml does that every three days (PER-15358).
#
# The PDP never uses SQLite, but its FTS5/zipfile CVEs (CVE-2026-11822,
# CVE-2026-11824, CVE-2025-70873) are still reported against sqlite-libs, which
# the official python:alpine image pins via the .python-rundeps virtual package.
# A plain `apk del sqlite-libs` is refused (that pin), and deleting the virtual
# cascade-purges the whole python runtime. So re-pin every OTHER python runtime
# shared object under a fresh virtual (derived dynamically, so it is
# arch-agnostic), then drop the original pin together with sqlite-libs.
RUN --mount=type=cache,target=/var/cache/apk \
    ln -s /var/cache/apk /etc/apk/cache && \
    apk update && \
    apk upgrade && \
    apk add bash libffi libressl gcompat 'ca-certificates>=20261020-r0' 'ca-certificates-bundle>=20261020-r0' && \
    apk add --no-cache --virtual .python-rundeps-nosqlite \
        $(apk info -qR .python-rundeps | grep '^so:' | grep -v 'libsqlite3') && \
    apk del .python-rundeps sqlite-libs && \
    python3 -c "import sys, _ssl, _hashlib, _decimal, zlib, _lzma, _bz2, _ctypes, pyexpat, _uuid; v = sys.version_info[:3]; f = {13: (3, 13, 18), 14: (3, 14, 10)}.get(v[1]); f and v >= f or sys.exit('CPython %s: no patched floor set for its branch, or below it' % sys.version)"


# Copy OPA binary from the build stage
COPY --from=opa_build --chmod=755 /opa /app/bin/opa

# Copy the Rust PDP binary from the builder stage
ARG TARGETPLATFORM
COPY --from=rust_builder --chmod=755 /app/${TARGETPLATFORM}/pdp /app/pdp

# Environment variables for OPA
ENV OPAL_INLINE_OPA_EXEC_PATH="/app/bin/opa"

# Set permissions and ownership for the application
RUN mkdir -p /config && chown -R permit:permit /config

# Ensure the `permit` user has the correct permissions for home directory and binaries
RUN chown -R permit:permit /home/permit /app /usr/local/bin

# Copy Kong routes and Gunicorn config
COPY kong_routes.json /config/kong_routes.json

# Install the locked Python dependencies (uv.lock) in one layer.
#
# uv comes from the `uv` stage and pyproject.toml/uv.lock are bind-mounted, so none of them
# ship. `uv export` writes the exact, hash-pinned set for this platform - including the
# [tool.uv] overrides that lift opal-client's aiofiles<1 cap (PER-16234) and opal-common's
# ddtrace<4 cap (PER-17853) - and `--no-deps` installs exactly that set. `--compile-bytecode`
# precompiles .pyc as pip did: the runtime user cannot write to site-packages, so without it
# every start would recompile. Nothing here resolves: a dependency only changes when uv.lock
# does. `--link-mode=copy`: the uv cache is a cache mount on another filesystem, where uv cannot
# hardlink and would warn before copying anyway.
#
# pip and setuptools (locked for opal-client and opal-common, which never import it) are removed
# after the install. The base image has no wheel to remove since Python 3.12.
#
# check_aiofiles_override.py and check_trust_store.py are bind-mounted, so they never ship,
# and run after the install: the first fails the build if opal-client leaves the version it
# expects, the second if certifi's bundle or the system trust store (from the apk layer above)
# still trusts the compromised eMudhra roots (PER-17672).
#
# uv leaves an empty /tmp/uv-<hash>.lock (its lock on the environment it installs into) that
# would otherwise ship. ddtrace, which opal_client imports, touches an empty file named with 16
# hex digits in the temp dir on import (ddtrace/internal/ipc.py), so the checks run with TMPDIR
# set to a directory this step then removes. The last step fails the build if this layer leaves
# anything in /tmp besides its own bind mounts (PER-17255).
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=from=uv,source=/uv,target=/usr/local/bin/uv \
    --mount=type=bind,source=pyproject.toml,target=/tmp/project/pyproject.toml \
    --mount=type=bind,source=uv.lock,target=/tmp/project/uv.lock \
    --mount=type=bind,source=check_aiofiles_override.py,target=/tmp/check_aiofiles_override.py \
    --mount=type=bind,source=check_trust_store.py,target=/tmp/check_trust_store.py \
    apk add --no-cache --virtual .build-deps build-base libffi-dev libressl-dev musl-dev zlib-dev && \
    uv export --project /tmp/project --frozen --no-dev --no-emit-project --no-header \
        --output-file /tmp/requirements.lock && \
    uv pip install --system --require-hashes --no-deps --compile-bytecode --link-mode=copy \
        --requirements /tmp/requirements.lock && \
    rm /tmp/requirements.lock && rm -f /tmp/uv-*.lock && \
    python -m pip uninstall -y --root-user-action=ignore pip setuptools && \
    rm -r "$(python3 -c 'import sysconfig; print(sysconfig.get_paths()["stdlib"])')/ensurepip" && \
    apk del .build-deps && \
    checks_tmp="$(mktemp -d)" && \
    TMPDIR="$checks_tmp" python /tmp/check_aiofiles_override.py && \
    TMPDIR="$checks_tmp" python /tmp/check_trust_store.py && \
    rm -r "$checks_tmp" && \
    left="$(find /tmp -mindepth 1 -maxdepth 1 ! -name project \
        ! -name check_aiofiles_override.py ! -name check_trust_store.py)" && \
    { [ -z "$left" ] || { echo "the dependency layer left files in /tmp: $left" >&2; exit 1; }; }

# The image also runs under a user ID that the cluster assigns, in group 0, as on OpenShift. So
# group 0 gets the owner's rights on the directories that the PDP writes to: the home directory
# (OPA's config and the PDP's state), the offline backup, and /app itself, where the log file
# goes unless OPAL_LOG_FILE_PATH says otherwise. What /app holds keeps its group. `permit` still
# owns them all, and is the default user.
RUN chgrp 0 /app && chmod g=u /app && \
    chgrp -R 0 /home/permit /app/backup && chmod -R g=u /home/permit /app/backup

# An assigned user ID has no home directory of its own.
ENV HOME=/home/permit

USER permit

# Copy the application code
COPY ./horizon /app/horizon

# The build fails unless the code that ships can write the offline backup into its directory, as
# `permit` and as a user ID that a cluster assigns, in group 0 (PER-21520). check_offline_backup.py
# is bind-mounted, so it never ships, and it deletes what it writes. -B keeps bytecode out of
# /app/horizon, -P keeps /tmp off the import path, and TMPDIR takes what an import leaves; each
# step then fails if anything else is left in /tmp, as the dependency layer does (PER-17255).
RUN --mount=type=bind,source=check_offline_backup.py,target=/tmp/check_offline_backup.py \
    checks_tmp="$(mktemp -d)" && \
    TMPDIR="$checks_tmp" PYTHONPATH=/app python -B -P /tmp/check_offline_backup.py /app/backup && \
    rm -r "$checks_tmp" && \
    left="$(find /tmp -mindepth 1 -maxdepth 1 ! -name check_offline_backup.py)" && \
    { [ -z "$left" ] || { echo "the backup check left files in /tmp: $left" >&2; exit 1; }; }
USER 1000680000:0
RUN --mount=type=bind,source=check_offline_backup.py,target=/tmp/check_offline_backup.py \
    checks_tmp="$(mktemp -d)" && \
    TMPDIR="$checks_tmp" PYTHONPATH=/app python -B -P /tmp/check_offline_backup.py /app/backup && \
    rm -r "$checks_tmp" && \
    left="$(find /tmp -mindepth 1 -maxdepth 1 ! -name check_offline_backup.py)" && \
    { [ -z "$left" ] || { echo "the backup check left files in /tmp: $left" >&2; exit 1; }; }
USER permit

# Version file for the application
COPY ./permit_pdp_version /app/permit_pdp_version

# Set the PATH to ensure the local binary paths are used
ENV PATH="/app/bin:/home/permit/.local/bin:$PATH"

# opal configuration --------------------------------
ENV OPAL_SERVER_URL="https://opal.permit.io"
ENV OPAL_LOG_DIAGNOSE="false"
ENV OPAL_LOG_TRACEBACK="false"
ENV OPAL_LOG_MODULE_EXCLUDE_LIST="[]"
ENV OPAL_INLINE_OPA_ENABLED="true"
ENV OPAL_INLINE_OPA_LOG_FORMAT="http"

# horizon configuration -----------------------------
# by default, the backend is at port 8000 on the docker host
# in prod, you must pass the correct url
ENV PDP_CONTROL_PLANE="https://api.permit.io"
ENV PDP_API_KEY="MUST BE DEFINED"
ENV PDP_REMOTE_CONFIG_ENDPOINT="/v2/pdps/me/config"
ENV PDP_REMOTE_STATE_ENDPOINT="/v2/pdps/me/state"
ENV PDP_VERSION_FILE_PATH="/app/permit_pdp_version"
# This is a default PUBLIC (not secret) key,
# and it is here as a safety measure on purpose.
ENV OPAL_AUTH_PUBLIC_KEY="ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDe2iQ+/E01P2W5/EZwD5NpRiSQ8/r/k18pFnym+vWCSNMWpd9UVpgOUWfA9CAX4oEo5G6RfVVId/epPH/qVSL87uh5PakkLZ3E+PWVnYtbzuFPs/lHZ9HhSqNtOQ3WcPDTcY/ST2jyib2z0sURYDMInSc1jnYKqPQ6YuREdoaNdPHwaTFN1tEKhQ1GyyhL5EDK97qU1ejvcYjpGm+EeE2sjauHYn2iVXa2UA9fC+FAKUwKqNcwRTf3VBLQTE6EHGWbxVzXv1Feo8lPZgL7Yu/UPgp7ivCZhZCROGDdagAfK9sveYjkKiWCLNUSpado/E5Vb+/1EVdAYj6fCzk45AdQzA9vwZefP0sVg7EuZ8VQvlz7cU9m+XYIeWqduN4Qodu87rtBYtSEAsru/8YDCXBDWlLJfuZb0p/klbte3TayKnQNSWD+tNYSJHrtA/3ZewP+tGDmtgLeB38NLy1xEsgd31v6ISOSCTHNS8ku9yWQXttv0/xRnuITr8a3TCLuqtUrNOhCx+nKLmYF2cyjYeQjOWWpn/Z6VkZvOa35jhG1ETI8IwE+t5zXqrf2s505mh18LwA1DhC8L/wHk8ZG7bnUe56QwxEo32myUBN8nHdu7XmPCVP8MWQNLh406QRAysishWhXVs/+0PbgfBJ/FxKP8BXW9zqzeIG+7b/yk8tRHQ=="

# Drop the control plane's ReBAC cache_rebuild callback: the permit_graph OPA plugin keeps OPA's
# ReBAC cache current without it. horizon keeps the callback anyway when PDP_OPA_PLUGINS leaves
# permit_graph off (not listed, or "enabled": false), because then nothing else fills that cache
# and every ReBAC check is denied.
ENV PDP_IGNORE_DEFAULT_DATA_UPDATE_CALLBACKS_URLS='["http://localhost:8181/v1/data/permit/rebac/cache_rebuild"]'
# We need to set v0_compatible to true to make sure the PDP works with the OPA v0
# syntax.
ENV OPAL_INLINE_OPA_CONFIG='{"v0_compatible": true}'
# if we are using the custom OPA binary, we need to load the permit plugin,
# if we don't then we MUST not add a non existing plugin
FROM main AS main-vanilla
# if we are using the vanilla OPA binary, we don't need to load the permit plugin
ENV PDP_OPA_PLUGINS='{}'

FROM main AS main-permit
# if we are using the custom OPA binary, we need to load the permit plugin,
ENV PDP_OPA_PLUGINS='{"permit_graph":{}}'

FROM main-${OPA_BUILD} AS application

# Environment variables with defaults
ENV PDP_HORIZON_HOST=0.0.0.0
ENV PDP_HORIZON_PORT=7001
ENV PDP_PORT=7000
ENV PDP_PYTHON_PATH=python3
ENV NO_PROXY=localhost,127.0.0.1,::1

# 7000 pdp port
# 7001 horizon port
# 8181 opa port
EXPOSE 7000 7001 8181

# Run the application using the startup script
CMD ["/app/pdp"]
