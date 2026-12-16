#!/usr/bin/env python3
"""NovaPay guard: a PreToolUse hook for the Bash tool.

Claude Code runs this script before every Bash command the agent wants to run.
It reads the hook message (JSON) from stdin. If the command is one of the few
things an agent must never do at NovaPay, it prints a friendly reason to stderr
and exits with code 2: Claude Code then cancels the command and shows the reason
to the agent. Anything else exits with code 0 and runs normally.

Think of it as a guard at the door: it does not slow down normal work, it only
stops the handful of commands that could hurt NovaPay or your AWS account.
"""
import json
import os
import re
import shlex
import sys

# Track 4 (Architecture & Leadership): always True. The architecture team only reads the AWS account.
READ_ONLY_AWS = True

STUDENT_ONLY = (
    "Only you, the human, type this command, with a ! in front "
    "(for example `! novapay reset`). The agent never runs it."
)

# Text patterns checked against the whole command line.
BLOCKED_PATTERNS = [
    (r"--no-preserve-root\b",
     "This would delete the whole computer, starting from the root folder /."),
]

# `novapay <command>` only the human types (checked when novapay is the program being run).
STUDENT_ONLY_NOVAPAY = {
    "reset": "`novapay reset` rebuilds the current module from a clean copy. " + STUDENT_ONLY,
    "destroy": "`novapay destroy` deletes everything NovaPay in your AWS account. " + STUDENT_ONLY,
    "handover": "`novapay handover` changes who owns NovaPay's infrastructure. " + STUDENT_ONLY,
}

# AWS CLI calls blocked in every repo: (service, operation) -> reason.
BLOCKED_AWS = {
    ("iam", "create-user"):
        "Agents never create IAM users. NovaPay has exactly one agent user, novapay-agent, "
        "and it was created by the Launch Stack.",
    ("iam", "create-access-key"):
        "Agents never create access keys. Your key was created by the Launch Stack and "
        "lives only in HQ Team Secrets.",
    ("secretsmanager", "get-secret-value"):
        "This would print a secret on the screen. NovaPay rule: never print a secret. "
        "You (the human) copy keys from the AWS console yourself.",
}

# Read-only verbs allowed when READ_ONLY_AWS is True.
READ_ONLY_PREFIXES = ("describe-", "list-", "get-", "lookup-", "head-")   # head-bucket / head-object only read metadata (T4 P2 take 09/12: the guard blocked `aws s3api head-bucket` on camera)
READ_ONLY_SERVICES = ("sts", "pricing")
# Global AWS CLI options that take a value (so the value is not the service name).
GLOBAL_WITH_VALUE = {
    "--region", "--profile", "--output", "--query", "--endpoint-url",
    "--cli-read-timeout", "--cli-connect-timeout", "--color", "--ca-bundle",
    "--cli-binary-format",
}


def _close_of(command, i):
    """Index just after the `)` that closes the `$(` starting at command[i]."""
    depth, j, quote = 0, i + 1, None
    while j < len(command):
        c = command[j]
        if quote == "'":
            quote = None if c == "'" else quote
        elif c == "\\":
            j += 1
        elif quote == '"' and c == '"':
            quote = None
        elif quote is None and c in "'\"":
            quote = c
        elif quote is None and c == "(":
            depth += 1
        elif quote is None and c == ")":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return len(command)


def split_command(command):
    """Split a shell command line the way the shell does, quotes respected.

    Returns (segments, substitutions): the simple commands separated by && || ; | & ( ) or a new line, and the
    insides of every $(...) and `...` (the shell runs those too, also inside double quotes). Text inside quotes is
    never split, so a commit message or a search pattern that mentions `aws` is just text (Carl's report 16/12:
    `git commit -m "... (aws command only, ..."` and a find for "aws aws_completer" were blocked)."""
    segments, subs, cur, quote, i, n = [], [], [], None, 0, len(command)

    def flush():
        s = "".join(cur).strip()
        if s:
            segments.append(s)
        cur.clear()

    while i < n:
        c = command[i]
        if quote == "'":                       # single quotes: everything is literal
            cur.append(c)
            quote = None if c == "'" else quote
            i += 1
            continue
        if c == "\\":                          # an escaped character is literal: \( \; \|
            cur.append(command[i:i + 2])
            i += 2
            continue
        if command.startswith("$(", i) and not command.startswith("$((", i):
            end = _close_of(command, i + 1)
            subs.append(command[i + 2:end - 1])
            cur.append("SUBST")
            i = end
            continue
        if c == "`":
            end = command.find("`", i + 1)
            end = n if end < 0 else end
            subs.append(command[i + 1:end])
            cur.append("SUBST")
            i = end + 1
            continue
        if quote == '"':
            cur.append(c)
            quote = None if c == '"' else quote
            i += 1
            continue
        if c in "'\"":
            quote = c
            cur.append(c)
            i += 1
            continue
        if c == "#" and (not cur or cur[-1].isspace()):   # a comment runs to the end of the line
            end = command.find("\n", i)
            i = n if end < 0 else end
            continue
        if c in ";|&()\n":
            flush()
            i += 1
            continue
        cur.append(c)
        i += 1
    flush()
    return segments, subs


def tokens_of(segment):
    try:
        return shlex.split(segment)
    except ValueError:
        return segment.split()


# Programs that run the command that follows them, and which of their options take a value.
WRAPPERS = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-U", "-r", "-t", "-D", "-R", "-T"},
    "env": {"-u", "--unset", "-C", "--chdir"},
    "time": {"-o", "-f", "--output", "--format"},
    "nohup": set(), "exec": {"-a"}, "nice": {"-n", "--adjustment"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "xargs": {"-I", "-n", "-P", "-d", "-L", "-a", "-E", "-s", "--max-args", "--max-procs", "--delimiter",
              "--arg-file", "--max-lines", "--max-chars", "--eof"},
    "watch": {"-n", "--interval", "-d"},
    "command": set(), "stdbuf": {"-i", "-o", "-e"}, "ionice": {"-c", "-n", "-p"}, "chronic": set(),
}
SHELLS = {"bash", "sh", "zsh", "dash"}


def command_position(toks):
    """Drop `FOO=bar`, `sudo -u x`, `env`, `timeout 30`... so toks[0] is the program that really runs.
    Options are skipped only right after a wrapper, never at the start of a plain segment."""
    toks = list(toks)
    while toks and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]):
        toks.pop(0)
    while toks and os.path.basename(toks[0]) in WRAPPERS:
        name = os.path.basename(toks.pop(0))
        if name == "command" and toks and toks[0] in ("-v", "-V"):
            return []   # `command -v aws` only asks where aws is
        with_value = WRAPPERS[name]
        while toks:
            t = toks[0]
            if t == "--":
                toks.pop(0)
                break
            if t in with_value:
                toks = toks[2:]
            elif t.startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t) \
                    or (name == "timeout" and re.match(r"^\d+(\.\d+)?[smhd]?$", t)):
                toks.pop(0)
            else:
                break
    return toks


def check_rm(toks):
    """Block `rm -rf /` and `rm -rf /*` (the whole computer)."""
    if os.path.basename(toks[0]) != "rm":
        return None
    args = toks[1:]
    flags = "".join(a.lstrip("-") for a in args if a.startswith("-") and not a.startswith("--"))
    long_flags = {a for a in args if a.startswith("--")}
    recursive = "r" in flags or "R" in flags or "--recursive" in long_flags
    force = "f" in flags or "--force" in long_flags
    targets = [a for a in args if not a.startswith("-")]
    if recursive and force and any(t in ("/", "/*") for t in targets):
        return "`rm -rf /` would delete the whole computer, starting from the root folder /."
    return None


def check_aws(toks):
    """Check an `aws <service> <operation> ...` call."""
    if os.path.basename(toks[0]) != "aws":
        return None
    positional = []
    skip = False
    for tok in toks[1:]:
        if skip:
            skip = False
            continue
        if tok.startswith("--"):
            if "=" not in tok and tok in GLOBAL_WITH_VALUE:
                skip = True
            continue
        if tok.startswith("-"):
            continue
        positional.append(tok)
        if len(positional) == 2:
            break
    if not positional:
        return None  # e.g. `aws --version`
    service = positional[0]
    operation = positional[1] if len(positional) > 1 else ""

    reason = BLOCKED_AWS.get((service, operation))
    if reason:
        return reason
    if service == "ssm" and operation in ("get-parameter", "get-parameters") \
            and "--with-decryption" in toks:
        return ("This would print a secret value from Parameter Store. "
                "NovaPay rule: never print a secret.")

    if READ_ONLY_AWS:
        allowed = (
            service in READ_ONLY_SERVICES
            or operation.startswith(READ_ONLY_PREFIXES)
            or operation in ("help", "wait")
            or (service == "s3" and operation == "ls")
            or (service == "dynamodb" and operation in ("scan", "query", "batch-get-item"))   # reads (T4 P2 09/12: a blocked scan on camera)
            or (service == "configure" and operation in ("list", "get"))
        )
        if not allowed:
            return (
                f"`aws {service} {operation}` is not a read-only command. In this module your "
                "team only reads the account: use describe-*, list-*, get-*, "
                "lookup-*, head-*, dynamodb scan/query, sts, pricing or ce get-*. If something must change, write it down "
                "as a recommendation for the team that owns it."
            )
    return None


READ_ONLY_NOVAPAY = ("legacy", "fire", "module", "deploy")


def check_novapay(toks):
    """Check a `novapay <command> ...` call."""
    if os.path.basename(toks[0]) != "novapay" or len(toks) < 2:
        return None
    sub = toks[1]
    if sub in STUDENT_ONLY_NOVAPAY:
        return STUDENT_ONLY_NOVAPAY[sub]
    if READ_ONLY_AWS and sub in READ_ONLY_NOVAPAY:
        return (f"`novapay {sub}` changes NovaPay (it starts, stops or changes things). "
                "In this module your team only reads the account: `novapay status` is fine. "
                "Write the change down as a recommendation for the team that owns it.")
    return None


def find_problem(command, depth=0):
    for pattern, reason in BLOCKED_PATTERNS:
        if re.search(pattern, command):
            return reason
    if depth > 3:
        return None
    segments, subs = split_command(command)
    for inner in subs:   # $(...) and `...` run too
        reason = find_problem(inner, depth + 1)
        if reason:
            return reason
    for segment in segments:
        toks = command_position(tokens_of(segment))
        if not toks:
            continue
        runs = [toks]
        # `find ... -exec aws ... \;` runs a program too.
        if os.path.basename(toks[0]) == "find":
            for i, t in enumerate(toks):
                if t in ("-exec", "-execdir", "-ok", "-okdir") and i + 1 < len(toks):
                    runs.append(command_position(toks[i + 1:]))
        for run in runs:
            if not run:
                continue
            for check in (check_rm, check_aws, check_novapay):
                reason = check(run)
                if reason:
                    return reason
        # Look inside `bash -c "..."`, `eval "..."`, `env -S "..."` and `watch "..."`.
        prog = os.path.basename(toks[0])
        inner = None
        if prog in SHELLS and "-c" in toks[1:]:
            i = toks.index("-c")
            inner = toks[i + 1] if i + 1 < len(toks) else None
        elif prog == "eval":
            inner = " ".join(toks[1:])
        elif " " in toks[0]:   # `watch "aws ..."`, `env -S "aws ..."`: one string holding a whole command
            inner = " ".join(toks)
        if inner:
            reason = find_problem(inner, depth + 1)
            if reason:
                return reason
    return None


def main():
    try:
        data = json.load(sys.stdin)
    except (ValueError, OSError):
        return 0  # not a hook message we understand: do not get in the way
    if data.get("tool_name") != "Bash":
        return 0
    command = (data.get("tool_input") or {}).get("command") or ""
    reason = find_problem(command)
    if reason:
        sys.stderr.write(
            "NovaPay guard stopped this command.\n"
            f"Why: {reason}\n"
            "What to do: tell the human what you wanted to do and why, and wait. "
            "Do not try another way around this rule (see POLICY.md).\n"
        )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
