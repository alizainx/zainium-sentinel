#!/bin/sh
# Run zsentinel for real on this machine and fail on anything unexpected.
#
#   ci/runtime-test.sh path/to/zsentinel
#
# 1. check: every escape this kernel's Landlock ABI can block must be
#    blocked; the ones it cannot must make run refuse an agent unless
#    --allow-weaker is given.
# 2. run: a policy error and a missing program must fail cleanly, and
#    name lookups must work in an agent sandbox.
# 3. learn --from a log writes a policy that runs, and grants no secrets.
# 4. watch and learn (need passwordless sudo): exec, write and connect must
#    show up, with no OverlayFS-internal or relative paths, and the learned
#    policy must run the program.
set -eu
Z=$(realpath "$1")
# On GitHub Actions the ::error:: line also becomes an annotation, which the
# public API shows without logging in.
fail() { echo "FAIL: $*" >&2; echo "::error::FAIL: $*"; exit 1; }
tmp=$(mktemp -d)
trap 'rc=$?; rm -rf "$tmp"; [ $rc -eq 0 ] || echo "::error::runtime-test.sh exited with $rc"' EXIT

# --- the kernel's Landlock ABI, as run reports it
"$Z" run -p policies/read-only.toml -- true 2>"$tmp/abi" || fail "run could not start true: $(cat "$tmp/abi")"
abi=$(sed -n 's/.*enforced (Landlock ABI \([0-9]*\)).*/\1/p' "$tmp/abi")
[ -n "$abi" ] || fail "no ABI in: $(cat "$tmp/abi")"
echo "kernel $(uname -r), Landlock ABI $abi"
echo "::notice::kernel $(uname -r), Landlock ABI $abi"

# --- check, with what this ABI must block
"$Z" check --allow-weaker >"$tmp/verify" || true
cat "$tmp/verify"
expect() { # expect <probe> blocked|open
    line=$(grep -E "^[A-Za-z ]+ +$1 " "$tmp/verify") || fail "probe $1 missing from check output"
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
# and check must pass with nothing escaped on one without.
if [ "$abi" -ge 10 ]; then
    "$Z" check >/dev/null || fail "check failed on ABI $abi"
else
    if "$Z" check >"$tmp/strict"; then fail "check passed on ABI $abi, which has gaps"; fi
    grep -q "NOT RUN" "$tmp/strict" || fail "agent was not refused on ABI $abi"
fi

# --- run must fail cleanly on bad input
printf 'name = "x"\nread_only_pathz = ["/"]\n' >"$tmp/bad.toml"
if "$Z" run -p "$tmp/bad.toml" -- true 2>"$tmp/err"; then fail "misspelled key accepted"; fi
grep -q "read_only_pathz" "$tmp/err" || fail "error does not name the bad key: $(cat "$tmp/err")"
if "$Z" run -p policies/read-only.toml -- /nonexistent/prog 2>/dev/null; then fail "missing program succeeded"; fi

# --- name lookups inside an agent sandbox. musl's getaddrinfo() with
# AI_ADDRCONFIG connects UDP to 127.0.0.1:65535 first; glibc doesn't, so
# the connect is also tried directly.
if [ -d /overlayer/syshub ]; then agent=policies/ai-agent.toml; else agent=policies/ai-agent-linux.toml; fi
"$Z" run -p "$agent" --allow-weaker -C "$tmp/dns" -- python3 -c '
import socket
socket.getaddrinfo("localhost", 443, flags=socket.AI_ADDRCONFIG)
socket.socket(socket.AF_INET, socket.SOCK_DGRAM).connect(("127.0.0.1", 65535))
' 2>"$tmp/err" || fail "AI_ADDRCONFIG lookup failed in the agent sandbox: $(tail -3 "$tmp/err")"

# --- every agent policy that keeps HOME, in a scratch HOME holding all the
# agents' folders: each agent may write its own folders and the project, and
# can't read the others', ~/.ssh or HOME itself.
toml() { python3 -c 'import sys, tomllib; p = tomllib.load(open(sys.argv[1], "rb")); print(" ".join(p.get("agent_dirs", [])) if p.get("keep_home") else "")' "$1"; }
repo=$(pwd); home="$tmp/home"
mkdir -p "$home/.ssh" "$home/project"; echo key >"$home/.ssh/id_ed25519"
all=""
for f in policies/*.toml; do for d in $(toml "$f"); do mkdir -p "$home/${d#\~/}"; all="$all $d"; done; done
for f in policies/*.toml; do
    mine=$(toml "$f"); [ -n "$mine" ] || continue
    # The globbing happens out here: inside, HOME can't be listed.
    others=$(for d in $all; do case " $mine " in *" $d "*) ;; *) echo "$home/${d#\~/}" ;; esac; done)
    out=$(cd "$home/project" && HOME="$home" "$Z" run -p "$repo/$f" --allow-weaker -- sh -c '
        mine=$1; shift
        for d in $mine; do d="$HOME/${d#\~/}"; touch "$d/p" 2>/dev/null || echo "cannot write $d"; done
        touch p 2>/dev/null || echo "cannot write the project"
        cat ~/.ssh/id_ed25519 2>/dev/null && echo "read ~/.ssh"
        ls ~ >/dev/null 2>&1 && echo "listed HOME"
        for d in "$@"; do ls "$d" >/dev/null 2>&1 && echo "read $d"; done
        true' sh "$mine" $others 2>"$tmp/agent-err") || fail "$f: run failed: $(cat "$tmp/agent-err")"
    [ -z "$out" ] || fail "$f: $(echo "$out" | tr '\n' '|')"
    echo "$f: own folders writable, other agents and HOME closed"
done

# --- learn --from a watch log, in the scratch HOME: a folder written under
# HOME becomes an agent_dir the learned policy can create, a secret is not
# granted, and the learned policy runs.
printf '%7s %-15s %s\n' 1 node "read  $home/.npmrc" 1 node "write $home/.npm/_logs/a.log" \
    1 node "connect tcp 1.1.1.1:8443" >"$tmp/learn.events"
echo token >"$home/.npmrc"
(cd "$home/project" && HOME="$home" "$Z" learn -p "$repo/policies/claude.toml" \
    --from "$tmp/learn.events" -o "$tmp/learned.toml") 2>/dev/null || fail "learn --from failed"
grep -q '"~/.npm",  # learned' "$tmp/learned.toml" || fail "learn: no ~/.npm in: $(cat "$tmp/learned.toml")"
grep -q "^tcp_connect = .*8443" "$tmp/learned.toml" || fail "learn: no port 8443"
grep -q "\.npmrc  (a secret" "$tmp/learned.toml" || fail "learn: .npmrc not listed as a secret"
out=$(cd "$home/project" && HOME="$home" "$Z" run -p "$tmp/learned.toml" --allow-weaker -- sh -c '
    mkdir -p ~/.npm/_logs && echo x >~/.npm/_logs/a.log || echo "cannot write ~/.npm"
    cat ~/.npmrc 2>/dev/null && echo "read ~/.npmrc"; true' 2>"$tmp/err") || fail "learned policy: $(cat "$tmp/err")"
[ -z "$out" ] || fail "learned policy: $out"
echo "learn --from: policy written and runs"

# --- watch, as root through sudo
if ! "$Z" watch --help >/dev/null 2>&1; then
    echo "built without the watch feature: watch not tested"
elif sudo -n true 2>/dev/null; then
    ws="$tmp/ws"
    sudo -n "$Z" watch -p policies/ai-agent-linux.toml --allow-weaker \
        -C "$ws" -o "$tmp/events" \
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

    # learn, live: the policy is the user's, and the program runs under it.
    sudo -n "$Z" learn -p policies/ai-agent-linux.toml --allow-weaker -C "$ws" \
        -o "$tmp/live.toml" -- sh -c 'echo hi > note.txt; cat note.txt' >/dev/null \
        || fail "learn failed"
    [ "$(stat -c %U "$tmp/live.toml")" = "$(id -un)" ] || fail "learned policy is not owned by the user"
    [ -s "$tmp/live.toml.events" ] || fail "learn kept no events"
    "$Z" run -p "$tmp/live.toml" --allow-weaker -C "$ws" -- sh -c 'cat note.txt' >/dev/null \
        || fail "the learned policy does not run the program"
    echo "learn: live policy written and runs"
else
    echo "no passwordless sudo: watch not tested"
fi
echo "runtime tests passed"
