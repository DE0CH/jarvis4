# Jarvis 4 session image: the base (session-image/base/: tools, harnesses, entrypoint, supervisor, carried over from
# Jarvis 1's session image) with Jarvis 4's machine side in front of it. jarvis-machine is the entry point: it makes the machine's key pairs, waits
# for the core's init (which prints them), takes the core's key from its Fly config (the core sets it), checks the succession cert, restores the predecessor's snapshot, pulls the secrets,
# then runs session-entrypoint (jarvis-tools) as its child (the keeper: rust/machine/src/keeper.rs). The base is pinned by digest in BASE below; moving it is a visible commit (the
# images workflow's pin job writes it after building a changed session-image/base/, and builds this image from that
# new base in the same run through --build-arg BASE).
ARG BASE=ghcr.io/de0ch/jarvis4-session:base-sha-fa524ff688ae@sha256:3cb32a441f690b013f4f33b35950ea072705f82b2e028353dc2948e460168a0b
# jarvis-machine (rust/machine) and e2e-kernel (rust/e2e-kernel, the kernel e2e a session runs: docs/RUNBOOK.md); their
# tests run in images.yml's test job, which this build waits for
FROM rust:1.99.1-bookworm AS build
WORKDIR /src/rust
COPY rust/ ./
RUN cargo build --release --locked -p jarvis-machine -p e2e-kernel \
 && install -D target/release/jarvis-machine /out/jarvis-machine && install -D target/release/e2e-kernel /out/e2e-kernel

# the aviary harness (DE0CH/aviary jarvis/hermit/README.md): aviary-gateway, the release session-image/aviary.json
# names (`gateway`: jarvis-<sha12>, built by aviary's jarvis.yml), checked against the sha256 written beside it
# (`gateway_sha256`). aviary's deploy run writes both (DE0CH/aviary docs/DEPLOY.md). The supervisor, its keeper and
# Claude Code are not in this image: a session's sandbox runs in DE0CH/aviary's own sandbox image, fetched by the
# digest aviary.json pins (aviary-sandbox)
FROM rust:1.99.1-bookworm AS aviary
COPY session-image/aviary.json /aviary.json
RUN set -eu; \
    tag=$(sed -n 's/.*"gateway": "\(jarvis-[0-9a-f]\{12\}\)".*/\1/p' /aviary.json); \
    sum=$(sed -n 's/.*"gateway_sha256": "\([0-9a-f]\{64\}\)".*/\1/p' /aviary.json); \
    test -n "$tag"; test -n "$sum"; \
    curl -fsSL -o /aviary-gateway "https://github.com/DE0CH/aviary/releases/download/$tag/aviary-gateway"; \
    printf '%s  /aviary-gateway\n' "$sum" | sha256sum -c -; \
    install -D -m 755 /aviary-gateway /out/aviary-gateway

# the session's own tools (session-image/tools/: schedule-wakeup, schedule-cron, retire-session, time-machine, jarvis-tail,
# aviary-sandbox, session-entrypoint, workspace-layer, yyc-talos), one
# Rust binary built and tested here so a session runs it and never builds it (Deyao, 2026-11-17: shell scripts are
# banned). aviary-sandbox's own test needs root and mounts: images.yml runs it (cargo test -- --ignored under sudo)
FROM rust:1.99.1-bookworm AS tools
WORKDIR /src/tools
COPY session-image/tools/ ./
RUN cargo test --release --locked && cargo build --release --locked && install -D target/release/jarvis-tools /out/jarvis-tools

FROM ${BASE}
COPY --from=build /out/jarvis-machine /out/e2e-kernel /usr/local/bin/
COPY --from=aviary /out/aviary-gateway /usr/local/bin/
COPY --from=tools /out/jarvis-tools /usr/local/bin/jarvis-tools
# the aviary release's pins as the harness reads them (aviary-sandbox: aviary's sandbox image, by digest)
COPY --chmod=644 session-image/aviary.json /usr/local/share/aviary.json
# task templates (tasks/<name>/, rust/router/src/tasks.rs): a task line's machine runs one of these instead of a harness;
# the image digest in the line's cert fixes which code that is
COPY tasks/ /opt/jarvis/tasks/
# jarvis-request: a session asks Deyao for something that needs his Face ID (an Inbox request, rust/router/src/inbox.rs)
COPY --chmod=755 session-image/bin/jarvis-request /usr/local/bin/jarvis-request
# peer messages (docs/DESIGN.md "Peer messages"): Claude Code refuses every direct cross-session message
# (managed settings: crossSessionInbound refuse); sessions talk through Jarvis (jarvis-message), and Jarvis's own
# messages reach claude through the Jarvis channel (an MCP channel server harness-claude.sh loads)
COPY --chmod=755 session-image/bin/jarvis-message session-image/bin/jarvis-channel session-image/bin/jarvis-channel-send /usr/local/bin/
USER root
# Only vouched inputs shape a machine (docs/DESIGN.md "Inputs to a machine"):
#  - the image's own ENV, recorded here, is the env jarvis-machine keeps (everything the machine's config adds
#    besides the core's key and the router's address is dropped at boot: rust/machine/src/vouch.rs clean_env);
#  - the OpenClaw and dsh runtime bundles, and aviary's sandbox image (aviary.json), are pinned by sha256, not only by URL.
RUN mkdir -p /opt/jarvis && env | grep -Ev '^(HOSTNAME|HOME|PWD|OLDPWD|SHLVL|_|TERM|USER|LOGNAME|SHELL)=' | sort > /opt/jarvis/image.env
COPY session-image/openclaw-runtime.json /opt/jarvis/openclaw-runtime.json
COPY --chmod=755 session-image/bin/openclaw /usr/local/bin/openclaw
COPY --chmod=755 session-image/bin/tofu /usr/local/bin/tofu
COPY session-image/dsh-runtime.json /opt/jarvis/dsh-runtime.json
COPY --chmod=755 session-image/bin/dsh-runtime /usr/local/bin/dsh-runtime
COPY --chmod=755 session-image/bin/opencode-instructions.py /usr/local/bin/opencode-instructions.py
# Claude Code's managed settings (crossSessionInbound refuse) and the Jarvis channel's MCP config. The directory is made
# first: a COPY --chmod=644 that creates it gives the DIRECTORY 644 too (no search bit), and then Claude Code, as user
# claude, stops at its "Settings Error … EACCES" prompt before Remote Control comes up: every new session stuck on
# "booting…" (2026-10-20). The check below (as claude) fails the build if anything here is unreadable again.
RUN install -d -m 755 -o root -g root /etc/claude-code
COPY --chmod=644 session-image/claude-code/managed-settings.json session-image/claude-code/jarvis-channel.json /etc/claude-code/
# the one command the core runs through Fly (core/fly.go initPath): no arguments; it prints this machine's
# public keys and lets boot go on
RUN printf '#!/bin/sh\nexec /usr/local/bin/jarvis-machine init\n' > /usr/local/bin/jarvis2-init \
 && chmod 755 /usr/local/bin/jarvis2-init \
 && ln -s /usr/local/bin/jarvis-machine /usr/local/bin/jarvis \
 && for t in schedule-wakeup schedule-cron retire-session time-machine jarvis-tail aviary-sandbox session-entrypoint workspace-layer yyc-talos harness-antigravity harness-aviary.sh; do ln -sfn /usr/local/bin/jarvis-tools /usr/local/bin/$t; done \
 && chmod -R a+rX,go-w /opt/jarvis/tasks
USER claude
# what the harness reads as user claude must be readable by it (see /etc/claude-code above): every directory searchable,
# every file readable, the JSON valid, the channel server runnable
RUN set -e; for d in $(find /etc/claude-code -type d); do [ -r "$d" ] && [ -x "$d" ] || { echo "unreadable dir $d" >&2; exit 1; }; done; \
    for f in $(find /etc/claude-code -type f); do [ -r "$f" ] || { echo "unreadable file $f" >&2; exit 1; }; done; \
    for f in /etc/claude-code/*.json; do python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$f"; done; \
    for b in jarvis-machine jarvis-request jarvis-message jarvis-channel jarvis-channel-send schedule-wakeup schedule-cron retire-session time-machine jarvis-tail aviary-sandbox; do [ -x /usr/local/bin/$b ] || { echo "not runnable: $b" >&2; exit 1; }; done; \
    ls /etc/claude-code/managed-settings.d >/dev/null 2>&1 || [ ! -e /etc/claude-code/managed-settings.d ]
# The entry point runs as root: jarvis-machine boot is the keeper (rust/machine/src/keeper.rs), Fly's main child for the
# machine's whole life, which the session (user claude) can't signal; it starts the boot steps and the harness as
# user claude and the supervisor's worker as root with claude's file access (DECISIONS 2026-10-21).
USER root
ENTRYPOINT ["/usr/local/bin/jarvis-machine", "boot"]
