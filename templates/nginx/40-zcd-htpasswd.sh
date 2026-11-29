#!/bin/sh
# zcd preview overlay: write the basic-auth file from ZCD_PREVIEW_HTPASSWD (one htpasswd line,
# injected from Secret Manager at instance start). The official nginx image runs every
# /docker-entrypoint.d/*.sh before starting nginx.
set -eu
mkdir -p /tmp/zcd
if [ -z "${ZCD_PREVIEW_HTPASSWD:-}" ]; then
    echo "40-zcd-htpasswd: ZCD_PREVIEW_HTPASSWD is empty; preview would be locked for everyone" >&2
    exit 1
fi
umask 077
printf '%s\n' "$ZCD_PREVIEW_HTPASSWD" > /tmp/zcd/htpasswd
# nginx workers run as the nginx user and must read the file; if that fails, preview stays locked (fail closed).
if ! chown nginx /tmp/zcd/htpasswd; then
    echo "40-zcd-htpasswd: cannot chown htpasswd to nginx; preview will reject every login" >&2
fi
chmod 0400 /tmp/zcd/htpasswd
