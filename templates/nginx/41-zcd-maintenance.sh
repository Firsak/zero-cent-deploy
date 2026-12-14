#!/bin/sh
# zcd maintenance filter: renders the nginx config before nginx starts. The official nginx
# entrypoint runs every /docker-entrypoint.d/*.sh first.
#   - ZCD_FILTER_PORT, ZCD_APP_PORT: the filter's port and the app's, substituted into the
#     template by envsubst with an explicit list, so nginx's own $uri, $host, $http_* stay;
#   - ZCD_MAINTENANCE_ALLOW: comma-separated "METHOD /path" or "METHOD /prefix/*" entries
#     (graduate.maintenance_allow), written as map lines to allow.map; an entry with anything
#     but letters, digits and . _ ~ - / fails the start, so nothing else reaches the config;
#   - nginx -t checks the result.
# Arguments (tests only): output directory, template. Defaults: /tmp/zcd and the image's template.
set -eu
out=${1:-/tmp/zcd}
template=${2:-/etc/zcd/zcd-maintenance.conf}

die() {
    echo "41-zcd-maintenance: $*" >&2
    exit 1
}

check_port() {
    case $2 in
    '' | *[!0-9]*) die "$1 must be a port number, got '$2'" ;;
    esac
    if [ "$2" -lt 1 ] || [ "$2" -gt 65535 ]; then
        die "$1 must be a port number, got '$2'"
    fi
}

check_port ZCD_FILTER_PORT "${ZCD_FILTER_PORT:-}"
check_port ZCD_APP_PORT "${ZCD_APP_PORT:-}"
if [ "$ZCD_FILTER_PORT" -eq "$ZCD_APP_PORT" ]; then
    die "ZCD_FILTER_PORT and ZCD_APP_PORT must differ"
fi

mkdir -p "$out"
entries=$(printf '%s\n' "${ZCD_MAINTENANCE_ALLOW:-}" | tr ',' '\n')
: >"$out/allow.map.tmp"
while IFS= read -r entry; do
    [ -n "$entry" ] || continue
    if ! printf '%s\n' "$entry" |
        grep -Eqx '(POST|PUT|PATCH|DELETE) ((/[A-Za-z0-9._~-]+)+(/|/\*)?|/|/\*)'; then
        die "ZCD_MAINTENANCE_ALLOW entry '$entry' is not a method and a path of letters, digits, '.', '_', '~', '-', '/' and a final '/*'"
    fi
    case $entry in
    *'*')
        # A prefix: a regex on "METHOD /path", dots escaped.
        prefix=$(printf '%s\n' "${entry%'*'}" | sed 's/\./\\./g')
        printf '"~^%s" 1;\n' "$prefix"
        ;;
    *) printf '"%s" 1;\n' "$entry" ;;
    esac >>"$out/allow.map.tmp"
done <<ENTRIES
$entries
ENTRIES
mv "$out/allow.map.tmp" "$out/allow.map"

# The list names exactly the two port variables: envsubst leaves every other $name alone.
# shellcheck disable=SC2016
envsubst '${ZCD_FILTER_PORT} ${ZCD_APP_PORT}' <"$template" >"$out/nginx.conf"
nginx -t -q -c "$out/nginx.conf"
