#!/usr/bin/env bash
# compression_static_dict_bypass across the module split, on a dynamic
# build. The static module stands aside for a dictionary only when the
# filter's $compression_dict_hit says the filter holds it, and finds that
# variable BY NAME at postconfiguration: the two .so files never link to
# each other, and either loads without the other. So this loads them the
# three ways that matter:
#
#   - the static module alone: the load must not fail on the variable
#     (nobody defines it), and the bypass stands aside on
#     Available-Dictionary alone, as it did before the variable existed;
#   - both, filter first, and both, static first (load order is module
#     order, and preconfiguration, where the filter adds the variable,
#     runs for every module before any postconfiguration): a held
#     dictionary gets dcz, an unknown one keeps the .br sidecar.
#
# The Test::Nginx suites cover the static build (02-dict-negotiation.t
# TEST 15-15h, 03-static.t TEST 28/32); they cannot unload the filter.
#
# Usage: test_dict_hit_dynamic.sh --build <nginx source dir whose objs/
#        holds nginx and both compression .so files>
# Needs curl and openssl. Listens on 127.0.0.1:$TEST_BASE_PORT+70 (19670).
set -euo pipefail

build=
while [ $# -gt 0 ]; do
    case $1 in
        --build) build=$2; shift 2 ;;
        *) echo "usage: $0 --build <nginx source dir>" >&2; exit 2 ;;
    esac
done
[ -n "$build" ] || { echo "usage: $0 --build <nginx source dir>" >&2; exit 2; }

nginx=$build/objs/nginx
static_so=$(cd "$build/objs" && pwd)/ngx_http_compression_static_module.so
filter_so=$(cd "$build/objs" && pwd)/ngx_http_compression_filter_module.so
for f in "$nginx" "$static_so" "$filter_so"; do
    [ -e "$f" ] || { echo "FAIL: missing $f (build with --add-dynamic-module)" >&2; exit 1; }
done

port=$(( ${TEST_BASE_PORT:-19600} + 70 ))
work=$(mktemp -d)
failures=0

stop() {
    if [ -f "$work/logs/nginx.pid" ]; then
        "$nginx" -p "$work" -c conf/nginx.conf -s stop 2>/dev/null || true
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            [ -f "$work/logs/nginx.pid" ] || break
            sleep 0.2
        done
    fi
}
# keeps the exit status of whatever ended the run
cleanup() {
    local rc=$?
    stop
    rm -rf "$work"
    exit "$rc"
}
trap cleanup EXIT

mkdir -p "$work/html/f" "$work/logs" "$work/conf"
for _ in $(seq 1 40); do printf 'dict-hit fixture body: shared material line\n'; done >"$work/html/f/app.js"
printf 'BR-SIDECAR-MARKER' >"$work/html/f/app.js.br"
for _ in $(seq 1 40); do printf "const shared = 'dict-hit fixture material';\n"; done >"$work/html/app.dict"
hit=$(openssl dgst -sha256 -binary "$work/html/app.dict" | base64 | tr -d '\n')
miss=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
# the one Vary line every response to such a request carries
dict_vary='Accept-Encoding, Available-Dictionary, Sec-Fetch-Site'

# write_conf LOAD_MODULE_LINES HTTP_LINES LOCATION_LINES
write_conf() {
    cat >"$work/conf/nginx.conf" <<EOF
$1
worker_processes 1;
error_log logs/error.log warn;
pid logs/nginx.pid;
events { worker_connections 64; }
http {
    access_log off;
    $2
    server {
        listen 127.0.0.1:$port;
        location /f/ {
            root html;
            default_type text/javascript;
            compression_static on;
            compression_static_dict_bypass on;
            $3
        }
    }
}
EOF
}

start() {
    # error.log is never truncated: the check at the end reads all
    # three loads, not only the last
    if ! "$nginx" -p "$work" -c conf/nginx.conf -t -q 2>"$work/t.err"; then
        echo "FAIL: $1: nginx -t: $(cat "$work/t.err")" >&2
        failures=$((failures + 1))
        return 1
    fi
    "$nginx" -p "$work" -c conf/nginx.conf
    # the file itself, so the probe logs nothing the final check would
    # take for an error
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        curl -s --max-time 2 -o /dev/null "http://127.0.0.1:$port/f/app.js" && return 0
        sleep 0.2
    done
    echo "FAIL: $1: nginx did not answer on $port" >&2
    failures=$((failures + 1))
    return 1
}

# check LABEL AVAILABLE_DICTIONARY WANT_CODING [WANT_BODY [WANT_VARY]]
check() {
    local got body vary rc=0
    # --max-time: a server that accepts and never answers is a failure of
    # this check, in ten seconds, not a run that waits for the job's timeout
    curl -s --max-time 10 -D "$work/h" -o "$work/b" \
        -H 'Accept-Encoding: gzip, deflate, br, zstd, dcb, dcz' \
        -H "Available-Dictionary: :$2:" "http://127.0.0.1:$port/f/app.js" || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "FAIL: $1: the request failed (curl exit $rc; 28 is its timeout)" >&2
        failures=$((failures + 1))
        return
    fi
    # No Content-Encoding (identity) is an answer, not a grep failure.
    got=$({ grep -i '^content-encoding:' "$work/h" || true; } | tr -d '\r' | awk '{print $2}')
    got=${got:-identity}
    if [ "$got" != "$3" ]; then
        echo "FAIL: $1: Content-Encoding $got, want $3" >&2
        failures=$((failures + 1))
        return
    fi
    if [ -n "${4:-}" ]; then
        body=$(cat "$work/b")
        if [ "$body" != "$4" ]; then
            echo "FAIL: $1: body is not the $3 sidecar" >&2
            failures=$((failures + 1))
            return
        fi
    fi
    if [ -n "${5:-}" ]; then
        # every Vary line, joined: one line is the whole expectation
        vary=$({ grep -i '^vary:' "$work/h" || true; } | tr -d '\r' | sed 's/^[Vv]ary: //' | paste -sd'|' -)
        if [ "$vary" != "$5" ]; then
            echo "FAIL: $1: Vary is \"$vary\", want \"$5\"" >&2
            failures=$((failures + 1))
            return
        fi
    fi
    echo "ok: $1: $got"
}

filter_http='compression_dict_file html/app.dict;
    compression_dict_assume_secure_transport on;'
filter_location='compression on;
            compression_min_length 1;
            compression_types text/javascript;'

# 1. The static module alone.
write_conf "load_module $static_so;" "" ""
if start "static alone"; then
    # with nothing to ask, held and unknown dictionaries alike; the identity
    # response still says which request fields chose it
    check "static alone, a dictionary: stands aside as before" "$hit" identity "" "$dict_vary"
    check "static alone, an unknown dictionary: stands aside as before" "$miss" identity "" "$dict_vary"
    stop
fi

# 2. and 3. Both modules, in each load order.
for order in "filter static" "static filter"; do
    lines=
    for m in $order; do
        if [ "$m" = filter ]; then lines="$lines
load_module $filter_so;"; else lines="$lines
load_module $static_so;"; fi
    done
    write_conf "$lines" "$filter_http" "$filter_location"
    if start "$order"; then
        check "$order: a held dictionary: dcz" "$hit" dcz "" "$dict_vary"
        check "$order: an unknown dictionary keeps the sidecar" "$miss" br BR-SIDECAR-MARKER "$dict_vary"
        stop
    fi
done

if grep -E '\[(emerg|alert|crit|error)\]' "$work/logs/error.log" >&2; then
    failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
    echo "FAIL: $failures check(s)" >&2
    exit 1
fi
echo "PASS"
