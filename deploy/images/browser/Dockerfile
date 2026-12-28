# workdir browser curated image (spec §12): Chromium + Playwright + VNC/noVNC.
# Min shape 2 vCPU / 4 GB / 16 GB. Built into ext4 by deploy/build-image.sh.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
# Playwright (npm) drives the system Google Chrome via channel:'chrome' / CDP;
# don't download Playwright's own browser bundle (keeps the image lean).
ENV PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1
RUN apt-get update && apt-get install -y --no-install-recommends \
      bash coreutils curl wget ca-certificates git socat iproute2 iputils-ping \
      python3 python3-pip python3-venv nodejs npm \
      xvfb fluxbox x11vnc novnc websockify x11-utils imagemagick \
      fonts-liberation \
    && wget -q https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb -O /tmp/chrome.deb \
    && apt-get install -y --no-install-recommends /tmp/chrome.deb && rm /tmp/chrome.deb \
    && npm i -g playwright \
    && rm -rf /var/lib/apt/lists/*
# Workspaces: mount-s3 with fuse3, and the file system client of the file server's version.
RUN curl -fsSL -o /tmp/mount-s3.deb https://s3.amazonaws.com/mountpoint-s3-release/latest/x86_64/mount-s3.deb \
    && apt-get update && apt-get install -y --no-install-recommends /tmp/mount-s3.deb fuse3 \
    && rm -rf /tmp/mount-s3.deb /var/lib/apt/lists/*
RUN curl -fsSL -o /usr/local/bin/file-system https://github.com/beeblastco/file-system/releases/download/v0.2.1/file-system-x86_64-unknown-linux-gnu \
    && echo "e5c7c1cf6425e06e4c105937bd5a908ae2fc51f052a701b81b312e20b7901f32  /usr/local/bin/file-system" | sha256sum -c - \
    && chmod 755 /usr/local/bin/file-system
COPY sandbox-guest-agent /usr/local/bin/sandbox-guest-agent
COPY sandbox-init /sbin/sandbox-init
RUN chmod +x /usr/local/bin/sandbox-guest-agent /sbin/sandbox-init && mkdir -p /workspace
