# Everything Electron needs to run headless on Linux, plus a real Secret Service keyring so
# safeStorage uses libsecret rather than its insecure fallback.
FROM node:22-trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      xvfb xauth dbus dbus-x11 gnome-keyring libsecret-1-0 \
      libgtk-3-0t64 libnss3 libasound2t64 libgbm1 libxss1 libxshmfence1 libdrm2 libxkbcommon0 \
      libatk-bridge2.0-0t64 libcups2t64 fonts-dejavu-core ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# The container runs as the caller's uid so files it writes in the mounted repo stay theirs.
# D-Bus refuses to start for a uid with no passwd entry, so run.sh adds one; this throwaway
# test image lets it.
RUN chmod a+w /etc/passwd
ENV XDG_CURRENT_DESKTOP=GNOME
COPY run.sh /usr/local/bin/nautilus-e2e
ENTRYPOINT ["/usr/local/bin/nautilus-e2e"]
