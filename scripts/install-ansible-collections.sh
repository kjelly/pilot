#!/usr/bin/env bash
# install-ansible-collections.sh <lock file> <destination directory>
#
# Installs the Ansible collections recorded in a lock file (images/ansible-collections.lock) into
# <destination directory>/ansible_collections without contacting galaxy.ansible.com: every
# collection is a git commit of a public repository, so an outage of the Galaxy service cannot fail
# an install, and a release cannot move under a build (kjelly/pilot#457).
#
# The lock has one collection per line, four whitespace-separated fields:
#
#   <fully qualified collection name> <release> <git URL> <40-character commit>
#
# Blank lines and lines whose first non-blank character is # are comments. The git URL is https://
# (the lock of this repository: cmd/pilot/cmd/ansible_collections_installer_test.go holds it to
# https://github.com/ansible-collections/) or file:// (the tests of this script, which install from
# local repositories).
#
# What this script does, in order:
#   1. Validates the whole lock (shape of every line, 40 lowercase hex digits, every collection once,
#      not empty). Any problem is exit status 2 before ansible-galaxy is started even once.
#   2. Runs `ansible-galaxy collection install --offline` on a temporary requirements file, with at
#      most MAX_ATTEMPTS attempts. Each attempt has its own time limit, its own empty ANSIBLE_HOME
#      and ANSIBLE_COLLECTIONS_PATH=<destination>, so a collection that happens to be installed in
#      the user's or the system's collections directory cannot stand in for one that is missing from
#      the lock. There is a pause between two attempts and none after the last.
#   3. Checks the result instead of trusting the exit status: the collections under
#      <destination>/ansible_collections are exactly the lock's set, each at exactly the release the
#      lock names, read from its MANIFEST.json. A check that fails counts as a failed attempt.
#
# The isolation holds with ansible-core alone, which is what CI and the delivery image install. The
# community `ansible` package also ships collections inside its Python package
# (site-packages/ansible_collections), and that directory is searched whatever
# ANSIBLE_COLLECTIONS_PATH says: with that package installed, a dependency that is missing from the
# lock is still satisfied from there (tested with ansible 12.0.0, ansible-core 2.19.2:
# `ansible.posix:2.1.0 is already installed, skipping`), and the check in step 3 reads only the
# destination, so it does not notice. Run the script, and keep CI and the image, on ansible-core.
#
# --no-deps is deliberately not used. With --offline, a collection whose dependency is not in the
# lock makes ansible-galaxy fail and name the dependency; --no-deps would install the collection
# anyway and the first playbook that needs the dependency would fail instead (ansible-core 2.19.15
# and 2.22.1).
#
# Exit status: 0 installed and verified; 1 every attempt failed; 2 the arguments or the lock are
# invalid. There are no environment variables to tune the script; its tests stand in for
# ansible-galaxy, timeout and sleep by PATH.
set -euo pipefail

readonly MAX_ATTEMPTS=3
readonly ATTEMPT_TIMEOUT=180s
readonly KILL_AFTER=30s
# Pause before attempt 2 and attempt 3.
readonly -a BACKOFF=(15 45)

fail() { # fail <status> <message>
  local status=$1
  shift
  echo "install-ansible-collections: $*" >&2
  exit "$status"
}

[[ $# -eq 2 ]] || fail 2 "usage: install-ansible-collections.sh <lock file> <destination directory>"
lock=$1
dest=$2
[[ -n $lock && -n $dest ]] || fail 2 "the lock file and the destination must not be empty"
[[ -f $lock && -r $lock ]] || fail 2 "$lock is not a readable file"
# The destination is made absolute once, here: ansible-galaxy and the check below run with a
# different working directory than the caller, and ANSIBLE_COLLECTIONS_PATH has to agree with -p.
case $dest in
  /*) ;;
  *) dest="$PWD/$dest" ;;
esac

# ---------------------------------------------------------------------------------------------
# 1. Validate the lock.
# ---------------------------------------------------------------------------------------------
declare -a fqcns=() releases=() urls=() commits=()
declare -A seen=()
problems=0
lineno=0
while IFS= read -r line || [[ -n $line ]]; do
  lineno=$((lineno + 1))
  # Tabs and spaces separate fields; a carriage return is not whitespace here, so a CRLF lock is
  # rejected below (it ends the commit field with \r) instead of being half-understood.
  read -r -a fields <<<"$line" || true
  if [[ ${#fields[@]} -eq 0 || ${fields[0]} == \#* ]]; then
    continue
  fi
  if [[ ${#fields[@]} -ne 4 ]]; then
    echo "install-ansible-collections: $lock:$lineno: want 4 fields <collection> <release> <git URL> <commit>, found ${#fields[@]}" >&2
    problems=$((problems + 1))
    continue
  fi
  fqcn=${fields[0]} release=${fields[1]} url=${fields[2]} commit=${fields[3]}
  ok=1
  if ! [[ $fqcn =~ ^[a-z0-9_]+\.[a-z0-9_]+$ ]]; then
    echo "install-ansible-collections: $lock:$lineno: \"$fqcn\" is not a <namespace>.<name> collection name" >&2
    ok=0
  fi
  if ! [[ $release =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$ ]]; then
    echo "install-ansible-collections: $lock:$lineno: \"$release\" is not a release number such as 1.2.3" >&2
    ok=0
  fi
  if ! [[ $url =~ ^(https|file)://[A-Za-z0-9._~/%@:+-]+$ ]]; then
    echo "install-ansible-collections: $lock:$lineno: \"$url\" is not an https:// or file:// git URL" >&2
    ok=0
  fi
  if ! [[ $commit =~ ^[0-9a-f]{40}$ ]]; then
    echo "install-ansible-collections: $lock:$lineno: \"$commit\" is not a full 40-character lowercase hex commit (a tag, a branch or a short hash can move or be ambiguous)" >&2
    ok=0
  fi
  if [[ $ok -eq 1 && -n ${seen[$fqcn]:-} ]]; then
    echo "install-ansible-collections: $lock:$lineno: $fqcn is already on line ${seen[$fqcn]}" >&2
    ok=0
  fi
  if [[ $ok -eq 0 ]]; then
    problems=$((problems + 1))
    continue
  fi
  seen[$fqcn]=$lineno
  fqcns+=("$fqcn")
  releases+=("$release")
  urls+=("$url")
  commits+=("$commit")
done <"$lock"
[[ $problems -eq 0 ]] || fail 2 "$lock has $problems invalid line(s); nothing was installed"
[[ ${#fqcns[@]} -gt 0 ]] || fail 2 "$lock lists no collection; nothing was installed"

# ---------------------------------------------------------------------------------------------
# 2. Install.
# ---------------------------------------------------------------------------------------------
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

requirements="$work/requirements.yml"
{
  echo "---"
  echo "collections:"
  for i in "${!fqcns[@]}"; do
    # The fields were validated above: nothing in them needs YAML quoting beyond the double quotes.
    echo "  - name: \"${urls[$i]}\""
    echo "    type: git"
    echo "    version: \"${commits[$i]}\""
  done
} >"$requirements"

# The expected set for the check, one <collection>=<release> per argument.
declare -a expected=()
for i in "${!fqcns[@]}"; do
  expected+=("${fqcns[$i]}=${releases[$i]}")
done

# verify prints every difference between what is installed and the lock, and fails if there is one.
verify() {
  python3 -I -c '
import json, os, sys

dest = sys.argv[1]
want = dict(arg.split("=", 1) for arg in sys.argv[2:])
root = os.path.join(dest, "ansible_collections")
problems = []
found = {}
if not os.path.isdir(root):
    problems.append("%s does not exist" % root)
else:
    for namespace in sorted(os.listdir(root)):
        namespace_dir = os.path.join(root, namespace)
        if namespace.endswith(".info") and os.path.isdir(namespace_dir):
            continue  # ansible-galaxy metadata of a collection installed from a Galaxy server
        if not os.path.isdir(namespace_dir):
            problems.append("unexpected entry %s" % namespace_dir)
            continue
        for name in sorted(os.listdir(namespace_dir)):
            collection_dir = os.path.join(namespace_dir, name)
            fqcn = "%s.%s" % (namespace, name)
            manifest = os.path.join(collection_dir, "MANIFEST.json")
            try:
                with open(manifest, encoding="utf-8") as handle:
                    info = json.load(handle)["collection_info"]
                installed = "%s.%s=%s" % (info["namespace"], info["name"], info["version"])
            except (OSError, ValueError, KeyError, TypeError) as err:
                problems.append("%s has no readable MANIFEST.json (%s)" % (collection_dir, err))
                continue
            if installed.split("=", 1)[0] != fqcn:
                problems.append("%s holds %s, not %s" % (collection_dir, installed.split("=", 1)[0], fqcn))
                continue
            found[fqcn] = installed.split("=", 1)[1]
for fqcn in sorted(want):
    if fqcn not in found:
        if not any(fqcn in problem for problem in problems):
            problems.append("%s is not installed" % fqcn)
    elif found[fqcn] != want[fqcn]:
        problems.append("%s is installed at %s, the lock says %s" % (fqcn, found[fqcn], want[fqcn]))
for fqcn in sorted(found):
    if fqcn not in want:
        problems.append("%s %s is installed but not in the lock" % (fqcn, found[fqcn]))
for problem in problems:
    print("install-ansible-collections: check: " + problem, file=sys.stderr)
sys.exit(1 if problems else 0)
' "$dest" "${expected[@]}"
}

attempt=0
last_status=0
while [[ $attempt -lt $MAX_ATTEMPTS ]]; do
  if [[ $attempt -gt 0 ]]; then
    echo "install-ansible-collections: attempt $attempt failed (status $last_status); waiting ${BACKOFF[$((attempt - 1))]}s before attempt $((attempt + 1)) of $MAX_ATTEMPTS" >&2
    sleep "${BACKOFF[$((attempt - 1))]}"
  fi
  attempt=$((attempt + 1))
  home=$(mktemp -d "$work/ansible-home.XXXXXX")
  echo "install-ansible-collections: attempt $attempt of $MAX_ATTEMPTS: ${#fqcns[@]} collection(s) from $lock into $dest"
  last_status=0
  # An isolated ANSIBLE_HOME and ANSIBLE_COLLECTIONS_PATH=<destination>: with ansible-core alone the
  # install resolves against the destination only (see the header for the community `ansible`
  # package). A failing command is the `if` condition, so `set -e` does not end the script.
  if GIT_TERMINAL_PROMPT=0 ANSIBLE_HOME="$home" ANSIBLE_COLLECTIONS_PATH="$dest" \
    timeout --kill-after="$KILL_AFTER" "$ATTEMPT_TIMEOUT" \
    ansible-galaxy collection install --offline -r "$requirements" -p "$dest"; then
    if verify; then
      echo "install-ansible-collections: installed and verified ${#fqcns[@]} collection(s) in $dest"
      exit 0
    fi
    last_status=1
    echo "install-ansible-collections: ansible-galaxy succeeded but the installed collections are not the lock's" >&2
  else
    last_status=$?
    if [[ $last_status -eq 124 || $last_status -eq 137 ]]; then
      echo "install-ansible-collections: ansible-galaxy did not finish within $ATTEMPT_TIMEOUT (status $last_status)" >&2
    fi
  fi
  rm -rf "$home"
done
fail 1 "no attempt installed the collections: $MAX_ATTEMPTS attempts, the last one ended with status $last_status"
