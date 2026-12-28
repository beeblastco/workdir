# workdir base curated image (spec §10.2).
# Built into an ext4 rootfs by deploy/build-image.sh.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      bash coreutils curl wget ca-certificates git socat iproute2 iputils-ping \
      python3 python3-pip python3-venv nodejs npm build-essential \
    && rm -rf /var/lib/apt/lists/*
# Workspaces: mount-s3 with fuse3, and the file system client of the file server's version.
RUN curl -fsSL -o /tmp/mount-s3.deb https://s3.amazonaws.com/mountpoint-s3-release/latest/x86_64/mount-s3.deb \
    && apt-get update && apt-get install -y --no-install-recommends /tmp/mount-s3.deb fuse3 \
    && rm -rf /tmp/mount-s3.deb /var/lib/apt/lists/*
RUN curl -fsSL -o /usr/local/bin/file-system https://github.com/beeblastco/file-system/releases/download/v0.2.1/file-system-x86_64-unknown-linux-gnu \
    && echo "e5c7c1cf6425e06e4c105937bd5a908ae2fc51f052a701b81b312e20b7901f32  /usr/local/bin/file-system" | sha256sum -c - \
    && chmod 755 /usr/local/bin/file-system
# The guest agent (built for Linux) is copied in by build-image.sh.
COPY sandbox-guest-agent /usr/local/bin/sandbox-guest-agent
COPY sandbox-init /sbin/sandbox-init
RUN chmod +x /usr/local/bin/sandbox-guest-agent /sbin/sandbox-init && mkdir -p /workspace
