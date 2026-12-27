#!/usr/bin/python3 -I
"""Start a program with the values of a locked vault: sudo -k /usr/local/lib/agent-safe/vault-run ID -- COMMAND

It starts as root, because only root can read the values. The program itself runs as the user "agent-safe-vault".
So a program of the normal user, such as an AI agent, can read neither the file nor the variables of the program.
"""
import json
import os
import pwd
import re
import sys

DANGEROUS = re.compile(r"(?:LD_|JDK_|OPENSSL|GEM_|PIP_|CLASSPATH|GLIBC|UV_|CARGO_|DYLD_|PYTHON|NODE_|NPM_|PHP_|PHPRC|GIT_|BASH|PERL|RUBY|JAVA_TOOL|_JAVA|GCONV|MALLOC|SSH_|SUDO|DOCKER_|COMPOSE_|AGENT_SAFE)|(?:PATH|HOME|USER|SHELL|IFS|ENV|TERM|LANG|TMPDIR|EDITOR|PAGER|BROWSER|HTTPS?_PROXY|ALL_PROXY|NO_PROXY|CDPATH|PS4)$", re.I)  # the same list as in checker/moveout.py
STORE = "/var/lib/agent-safe-vault"


def main():
    if len(sys.argv) < 4 or not re.fullmatch(r"[0-9a-f]{16}", sys.argv[1]) or sys.argv[2] != "--":
        sys.exit("Use: sudo -k /usr/local/lib/agent-safe/vault-run ID -- COMMAND")
    if os.geteuid():
        sys.exit("STOP: start this with sudo.")
    try:
        with open(f"{STORE}/{sys.argv[1]}/values.json", encoding="utf-8") as f:
            values = json.load(f)
    except OSError:
        sys.exit("STOP: there is no locked vault with this ID.")
    if not isinstance(values, dict) or not all(isinstance(v, str) and "\0" not in v and re.fullmatch(r"[A-Za-z_]\w*", k, re.A) and not DANGEROUS.match(k) for k, v in values.items()):
        sys.exit("STOP: the vault has a name that can change how a program starts, or it is damaged.")
    user = pwd.getpwnam("agent-safe-vault")
    os.setgroups([])
    os.setresgid(user.pw_gid, user.pw_gid, user.pw_gid)
    os.setresuid(user.pw_uid, user.pw_uid, user.pw_uid)
    os.umask(0o077)
    env = {k: os.environ[k] for k in ("LANG", "LC_ALL", "TERM") if k in os.environ}
    env.update(values, PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", HOME=user.pw_dir, USER=user.pw_name)
    try:
        os.listdir(".")
        os.execvpe(sys.argv[3], sys.argv[3:], env)
    except PermissionError:
        sys.exit("STOP: the user agent-safe-vault cannot read this folder or program. Give it the right to read, for example with setfacl.")
    except OSError:
        sys.exit("STOP: the program could not start. Look at its name.")


main()
