#!/bin/sh
# Run zsentinel for real on this machine and fail on anything unexpected.
#
#   ci/runtime-test.sh path/to/zsentinel
#
# 1. verify: every escape this kernel's Landlock ABI can block must be
#    blocked; the ones it cannot must make guard refuse an agent unless
#    --allow-weaker is given.
# 2. guard: a policy error and a missing program must fail cleanly, and
#    name lookups must work in an agent sandbox.
# 3. watch (needs passwordless sudo): exec, write and connect must show up,
#    and no OverlayFS-internal or relative paths.
set -eu
Z=$(realpath "$1")
# On GitHub Actions the ::error:: line also becomes an annotation, which the
# public API shows without logging in.
fail() { echo "FAIL: $*" >&2; echo "::error::FAIL: $*"; exit 1; }
tmp=$(mktemp -d)
trap 'rc=$?; rm -rf "$tmp"; [ $rc -eq 0 ] || echo "::error::runtime-test.sh exited with $rc"' EXIT

# --- the kernel's Landlock ABI, as guard reports it
"$Z" guard -p policies/read-only.toml -- true 2>"$tmp/abi" || fail "guard could not run true: $(cat "$tmp/abi")"
abi=$(sed -n 's/.*enforced (Landlock ABI \([0-9]*\)).*/\1/p' "$tmp/abi")
[ -n "$abi" ] || fail "no ABI in: $(cat "$tmp/abi")"
echo "kernel $(uname -r), Landlock ABI $abi"
echo "::notice::kernel $(uname -r), Landlock ABI $abi"

# --- verify, with what this ABI must block
"$Z" verify --allow-weaker >"$tmp/verify" || true
cat "$tmp/verify"
expect() { # expect <probe> blocked|open
    line=$(grep -E "^[A-Za-z ]+ +$1 " "$tmp/verify") || fail "probe $1 missing from verify output"
    case "$2:$line" in
        blocked:blocked*) ;;
        open:ESCAPED*) ;;
        *) fail "probe $1: expected $2, got: $line" ;;
    esac
}
for p in env-secret write read-dir tcp mptcp icmp io-uring tiocsti; do expect "$p" blocked; done
if [ "$abi" -ge 6 ]; then s=blocked; else s=open; fi
expect signal $s; expect abstract-socket $s
if [ "$abi" -ge 9 ]; then expect unix-socket blocked; else expect unix-socket open; fi
# The agent policy allows UDP 53; the probe sends elsewhere.
if [ "$abi" -ge 10 ]; then expect udp blocked; else expect udp open; fi

# Without --allow-weaker an agent must be refused on a kernel with gaps,
# and verify must pass with nothing escaped on one without.
if [ "$abi" -ge 10 ]; then
    "$Z" verify >/dev/null || fail "verify failed on ABI $abi"
else
    if "$Z" verify >"$tmp/strict"; then fail "verify passed on ABI $abi, which has gaps"; fi
    grep -q "NOT RUN" "$tmp/strict" || fail "agent was not refused on ABI $abi"
fi

# --- guard must fail cleanly on bad input
printf 'name = "x"\nread_only_pathz = ["/"]\n' >"$tmp/bad.toml"
if "$Z" guard -p "$tmp/bad.toml" -- true 2>"$tmp/err"; then fail "misspelled key accepted"; fi
grep -q "read_only_pathz" "$tmp/err" || fail "error does not name the bad key: $(cat "$tmp/err")"
if "$Z" guard -p policies/read-only.toml -- /nonexistent/prog 2>/dev/null; then fail "missing program succeeded"; fi

# --- name lookups inside an agent sandbox. musl's getaddrinfo() with
# AI_ADDRCONFIG connects UDP to 127.0.0.1:65535 first; glibc doesn't, so
# the connect is also tried directly.
if [ -d /overlayer/syshub ]; then agent=policies/ai-agent.toml; else agent=policies/ai-agent-linux.toml; fi
"$Z" guard -p "$agent" --allow-weaker --workspace "$tmp/dns" -- python3 -c '
import socket
socket.getaddrinfo("localhost", 443, flags=socket.AI_ADDRCONFIG)
socket.socket(socket.AF_INET, socket.SOCK_DGRAM).connect(("127.0.0.1", 65535))
' 2>"$tmp/err" || fail "AI_ADDRCONFIG lookup failed in the agent sandbox: $(tail -3 "$tmp/err")"

# --- watch, as root through sudo
if ! "$Z" watch --help >/dev/null 2>&1; then
    echo "built without the watch feature: watch not tested"
elif sudo -n true 2>/dev/null; then
    ws="$tmp/ws"
    sudo -n "$Z" watch -p policies/ai-agent-linux.toml --allow-weaker \
        --workspace "$ws" -o "$tmp/events" \
        -- sh -c 'echo hi > note.txt; cat note.txt; python3 -c "import socket; socket.create_connection((\"1.1.1.1\", 443), 5)"' \
        || fail "watch failed"
    head -5 "$tmp/events"
    [ "$(stat -c %U "$tmp/events")" = "$(id -un)" ] || fail "events file is not owned by the user"
    grep -qE " exec +/.*/cat$" "$tmp/events" || fail "no exec of cat"
    grep -qE " (write|rw) +$ws/note.txt$" "$tmp/events" || fail "no write of note.txt"
    grep -q " connect tcp 1.1.1.1:443$" "$tmp/events" || fail "no connect to 1.1.1.1:443"
    bad=$(grep -E " (read|write|rw|exec) +[^/ ]" "$tmp/events" | head -5 | tr '\n' '|')
    [ -z "$bad" ] || fail "relative path in events: $bad"
    [ "$(stat -c %U "$ws/note.txt")" = "$(id -un)" ] || fail "program did not run as the user"
    ls /sys/fs/cgroup | grep -q '^zsentinel-' && fail "a zsentinel cgroup was left behind"
    echo "watch: $(wc -l <"$tmp/events") events"
else
    echo "no passwordless sudo: watch not tested"
fi
echo "runtime tests passed"
