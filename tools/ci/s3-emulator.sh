#!/bin/sh
# Starts SeaweedFS as a local S3 emulator on port ${PORT:-18333} and creates the test bucket
# ${BUCKET:-nautilus-test}. Used by CI and for local runs; `docker rm -f nt-seaweed` stops it.
# (MinIO images are no longer pullable, so SeaweedFS stands in; it enforces If-Match and
# If-None-Match with 412 like S3.)
set -eu
PORT="${PORT:-18333}"
BUCKET="${BUCKET:-nautilus-test}"
IMAGE="${SEAWEEDFS_IMAGE:-chrislusf/seaweedfs:4.55}"
if ! docker inspect nt-seaweed >/dev/null 2>&1; then
  docker run -d --name nt-seaweed -p "$PORT:8333" "$IMAGE" server -s3 >/dev/null
fi
i=0
# 200 = created, 409 = it already exists (a second run against the same container).
until code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT "http://localhost:$PORT/$BUCKET") &&
  { [ "$code" = 200 ] || [ "$code" = 409 ]; }; do
  i=$((i + 1))
  if [ "$i" -ge 60 ]; then
    echo "SeaweedFS did not come up on port $PORT" >&2
    docker logs nt-seaweed >&2 || true
    exit 1
  fi
  sleep 1
done
echo "S3 emulator ready: http://localhost:$PORT, bucket $BUCKET"
