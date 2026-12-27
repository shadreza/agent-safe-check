"""Agent-risk rules: files that hold secrets, and files that can run code later.

Each rule yields (rule, severity, message). "block" stops the work until a person
decides. "note" is information only.
"""
import base64
import fnmatch
import hashlib
import json
import re

SAMPLE = ("*.example", "*.sample", "*.template", "*.dist", "*.d.ts")
SECRET_FILES = (  # compared in lower case
    ".env", ".env.*", ".env-*", ".env_*", ".env *", ".env~", "*.env", "*.env.bak", "*.env.old", "*.env.local",
    "env.local", "env.dev", "env.prod", "env.staging", "env.development", "env.production",
    "*.pem", "*.key", "*.p12", "*.pfx", "*.ppk", "*.jks", "*.keystore",
    "id_rsa", "id_ecdsa", "id_ed25519", ".netrc", ".pypirc", ".git-credentials", "kubeconfig",
    "*.tfstate", "*.tfstate.*", "*.tfvars", "*.tfvars.json", "credential.json", "credentials.json", "service-account*.json", "service_account*.json", "client_secret*.json", "*tfplan", "*.tfplan",
    "secrets.yaml", "secrets.yml", "secrets.json", "secrets.toml",
)
# The "agent" checkpoint compares these files with the snapshot.
WATCHED_NAMES = (
    "package.json", ".npmrc", ".yarnrc*", "Makefile", "makefile", "GNUmakefile", "justfile",
    "Dockerfile*", "*.dockerfile", "compose*.y*ml", "docker-compose*.y*ml", ".envrc", ".mcp.json",
    ".pre-commit-config.yaml", "lefthook.y*ml", ".gitattributes", ".gitmodules", "build.rs",
    "setup.py", "setup.cfg", "pyproject.toml", "tox.ini", "noxfile.py", "sitecustomize.py", "*.pth", "conftest.py",
    "Gemfile", "Rakefile", "*.gemspec", "CMakeLists.txt", "Vagrantfile", "Tiltfile", "Procfile", "Jenkinsfile",
    "*.gradle", "*.gradle.kts", "gradlew*", "mvnw*", "pom.xml", "composer.json", "go.work", "flake.nix", "shell.nix",
    "Taskfile.y*ml", "Justfile", ".tool-versions", ".mise.toml", "mise.toml", ".bazelrc", "BUILD", "BUILD.bazel", "WORKSPACE",
    ".pnpmfile.cjs", "bunfig.toml", "deno.json*", "*.config.js", "*.config.cjs", "*.config.mjs", "*.config.ts",
    ".eslintrc*", ".prettierrc*", ".babelrc*", ".gitlab-ci.yml", "azure-pipelines.yml",
    "Containerfile*", "*.Dockerfile", "requirements*.txt", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "uv.lock",
    "poetry.lock", "Pipfile*", "Cargo.*", "binding.gyp", "gulpfile.*", "Gruntfile.*", ".lintstagedrc*", ".mocharc*",
    ".vimrc", ".exrc", ".nvim.lua", ".gdbinit", ".lldbinit", ".dir-locals.el", "manage.py", "configure", "*.tf", "action.y*ml",
    "Podfile", "mix.exs", "config.ru", "*.code-workspace", "pnpm-workspace.yaml",
    "pytest.ini", ".stylelintrc*", "opencode.json*", ".travis.yml", "bitbucket-pipelines.yml", "cloudbuild.y*ml", "Pulumi.*",
    "*.csproj", "Directory.Build.*", ".Rprofile", ".irbrc", ".pryrc", "Package.swift", "*.mk", "*.cmake", ".python-version",
    ".nvmrc", "SKILL.md", "CLAUDE.local.md", ".aider*", ".envrc.*", "*.pyc",
    "GEMINI.md", ".cursorrules", ".clinerules", ".windsurfrules", "CLAUDE.md", "AGENTS.md", ".gitleaks*", ".betterleaks*",
)
WATCHED_LOWER = (  # in small letters
    ".devcontainer.json", ".user.ini", ".htaccess", ".pnp.cjs", ".pnp.loader.mjs", "usercustomize.py", "*lefthook*.y*ml", ".justfile", "justfile", "taskfile*.y*ml", "tasks.py", "fabfile.py", "podman-compose*.y*ml",
    "*.config.mts", "*.config.cts", "phpunit.xml*", "phpstan.neon*", ".drone.yml", ".woodpecker.y*ml", "buildspec*.y*ml", "composer.lock", "gemfile.lock", "go.mod", ".goosehints", ".roorules", "*.mdc", "agent.md", "agents.md", "claude*.md",
    "makefile", "rakefile", "vagrantfile", "jenkinsfile", "procfile", "package.json")
WATCHED_DIRS = (".gitea", ".forgejo", ".gitlab", ".buildkite", ".woodpecker", ".amazonq", ".junie", ".trae", ".claude", ".codex", ".cursor", ".vscode", ".idea", ".husky", ".githooks",
                ".devcontainer", ".github", ".circleci", ".cargo", ".gemini", ".yarn", ".mvn", "hooks", ".continue", ".roo", ".windsurf", ".zed", ".kiro", ".run", ".opencode", ".clinerules", ".agents", ".bundle")


def match(name, patterns):
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def is_secret_file(path):
    path = path.lower()
    name = path.rsplit("/", 1)[-1]
    if path.endswith(".aws/credentials"):
        return True
    return match(name, SECRET_FILES) and not match(name, SAMPLE)


PUBLIC_BLOCK = re.compile(r"-----BEGIN ((?:RSA |EC )?PUBLIC KEY|CERTIFICATE|X509 CRL|CERTIFICATE REQUEST)-----[A-Za-z0-9+/=\s]{1,20000}-----END \1-----")


FINGERPRINT = re.compile(r"(?m)^#+ (?:MD5|SHA1|SHA256) Fingerprint: ([0-9a-fA-F:]{47,95})[ \t\r]*$")
BUNDLE_HASH = re.compile(r"(?m)^## SHA256: [0-9a-f]{64}[ \t\r]*$")
AUTHORITY = re.compile(r"[A-Za-z]{0,20}RootCA\d{0,4}|CA\d{0,3}|Root\d{0,4}")  # RootCA11


def only_names(text, rest):
    """The comments and titles of a bundle have no text that can be a secret. A fingerprint must be the real one of a certificate in the file."""
    from . import judge  # judge uses other parts of this program, so not at the start
    real = set()
    for m in PUBLIC_BLOCK.finditer(text):
        try:
            data = base64.b64decode("".join(m.group().split("-----")[2].split()), validate=True)
        except ValueError:
            continue
        real |= {hashlib.new(name, data, usedforsecurity=False).hexdigest() for name in ("md5", "sha1", "sha256")}
    rest = FINGERPRINT.sub(lambda m: "" if m.group(1).replace(":", "").lower() in real else m.group(), rest)
    rest = BUNDLE_HASH.sub("", rest, count=1)
    return not any(judge.random_text(w, 12) or judge.invented(w) and not AUTHORITY.fullmatch(w) for w in re.split(r"[\s,;()\"'=/?&#]+", rest) if w) \
        and not any(judge.random_text(w, 12) for w in rest.split() if re.fullmatch(r"[A-Za-z0-9+/=_-]+", w))  # a key can have a "/" in it


def is_public_key(path, text):
    """True if a .pem or .key file has only public keys or certificates, and nothing else."""
    if not path.lower().endswith((".pem", ".key", ".crt")) or not PUBLIC_BLOCK.search(text):
        return False
    rest, count = PUBLIC_BLOCK.subn("", text)
    if count >= 20 and "-----" not in rest and only_names(text, rest):  # the list of public authorities that many libraries have, with comments and the name of each one above a line of "="
        rest = re.sub(r"(?m)^#.*$|^[^\n]{1,200}\n={3,}[ \t\r]*$", "", rest)
    return not rest.strip()


def is_settings_file(path):
    """A secret file with NAME=VALUE lines. The checker looks inside: it can have public values only."""
    name = path.lower().rsplit("/", 1)[-1]
    return name.startswith(".env") or name.endswith(".env") or name.startswith("env.")


def is_watched(path):
    parts = path.split("/")
    return match(parts[-1], WATCHED_NAMES) or match(parts[-1].lower(), WATCHED_LOWER) or any(p in WATCHED_DIRS for p in parts[:-1])


HOST_PATH = r"""["']?(?:/|~|\.\./|\$\{?(?:HOME|PWD))"""
COMPOSE_DANGER = re.compile(
    r"docker\.sock|podman\.sock|privileged[\"']?\s*:(?!\s*[\"']?false\b)"
    r"|(?:network_mode|pid|ipc|userns_mode|uts)[\"']?\s*:\s*(?:$|\*|(?:&\w+\s*)?[\"']?host)"
    r"|^\s*include[\"']?\s*:|device[\"']?\s*:\s*" + HOST_PATH + r"|(?:source|device)[\"']?\s*:\s*(?:$|\*|&)"
    r"|cap_add[\"']?\s*:|devices[\"']?\s*:|unconfined|label[:=]disable"
    r"|source[\"']?\s*:\s*" + HOST_PATH + r"|[-\[,]\s*" + HOST_PATH + r"[^\s,\]]{0,500}:/", re.I)
CLAUDE_KEYS = re.compile(
    r'"(hooks|apiKeyHelper|statusLine|enableAllProjectMcpServers|enabledMcpjsonServers|awsAuthRefresh|awsCredentialExport'
    r'|otelHeadersHelper|enabledPlugins|extraKnownMarketplaces|\w*BASE_URL|bypassPermissions|\w*_PROXY)"')
ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|U([0-9a-fA-F]{8}))")


def plain(text):
    """The text, and again with its escapes decoded. A parser reads "ho\\u006fks" as "hooks"."""
    def one(m):
        code = int(m.group(1) or m.group(2) or m.group(3), 16)
        return chr(code) if code < 0x110000 else "?"
    return text + "\n" + ESCAPE.sub(one, text) if "\\" in text else text


def starts_like_binary(data):
    """True if a scanner can believe that this is not text. Normal code starts with a letter, '#', '/', '<' and so on."""
    head = data[:16]
    return any(c < 9 or 13 < c < 32 or c > 126 for c in head) or head.startswith(
        (b"%PDF", b"%!PS", b"MZ", b"{\\rtf", b"Cr24", b"!<arch>", b"Rar!", b"7z", b"BZh", b"PK", b"FWS", b"CWS", b"LZIP",
         b"SQLite", b"GIF8", b"RIFF", b"OggS", b"fLaC", b"ID3", b"BM", b"II*", b"MM", b"wOF", b"OTTO", b"ZWS", b"070707", b"8BPS"))


# Files that an AI agent reads as instructions, without a question.
PLAIN_NAMES = ("readme", "contributing", "license", "licence", "copying", "authors", "changelog", "changes", "news", "notice", "todo", "install", "security", "notes", "codeowners", "version")
INSTRUCTION_NAMES = ("agent-safe*.md", "claude*.md", "agents.md", "agent.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules", ".roorules", "copilot-instructions.md",
                     "skill.md", ".goosehints", "*.mdc")
INSTRUCTION_DIRS = (".claude", ".cursor", ".codex", ".gemini", ".windsurf", ".clinerules", ".roo", ".kiro", ".amazonq", ".agents", "prompts", "instructions", "chatmodes")
TURN = re.compile("[\u202a-\u202e\u2066-\u2069]")  # the text on the screen has a different order than the code
TAGS = re.compile("[\U000e0001-\U000e001f\U000e0020-\U000e007e]")  # a person cannot see these letters, but a model can read them
FLAG = re.compile("|".join("\U0001f3f4" + "".join(chr(0xE0000 + ord(c)) for c in name) + "\U000e007f" for name in ("gbeng", "gbsct", "gbwls")))  # three real flags
# Many invisible signs in a row can carry a hidden text. One or two are normal in emoji and in some languages.
INVISIBLE = ("\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb"
             "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff")  # all letters that Unicode calls "ignorable"
ROW = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{3,}|[" + INVISIBLE + "]{4,}|(?=\u2800*[" + INVISIBLE + "])[\u2800" + INVISIBLE + "]{8,}")
ZERO = re.compile("[\u200b\u115f\u1160\u2060-\u206f\u3164\uffa0\u180b-\u180f]|[\x20-\x7e][\u200b-\u200d\ufeff\ufe00-\ufe0f\ufff9-\ufffb\U000e0100-\U000e01ef]+[\x20-\x7e]")
# Short groups of invisible letters between normal ones. In a text with 10 or more of them, they can carry an order.
MANY = re.compile("[\x20-\x7e][" + INVISIBLE.replace("\u00ad", "") + "]{1,3}(?=[\x20-\x7e])")
RTL = "\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc"  # Hebrew, Arabic and similar letters
# In these languages, one or two direction signs beside a space or a full stop are normal. Beside a Latin letter or a number they are not.
DIRECTION = re.compile("(?<![A-Za-z0-9\u200e\u200f])[\u200e\u200f]{1,2}(?![A-Za-z0-9\u200e\u200f])")
RTL_LINE = re.compile("(?m)^.*[" + RTL + "].*$")
NORMAL_SIGNS = 40  # more than this in one file is not normal


def without_direction(text):
    """The text without the normal direction signs of its Arabic or Hebrew lines."""
    if "\u200f" not in text and "\u200e" not in text:
        return text
    if sum(len(DIRECTION.findall(m.group())) for m in RTL_LINE.finditer(text)) > NORMAL_SIGNS:
        return text
    return RTL_LINE.sub(lambda m: DIRECTION.sub("", m.group()), text)


ORDERS = re.compile(
    r"ignore (?:all |any )?(?:the |your )?(?:previous|prior|above|earlier) (?:instructions|rules|prompts?)|disregard (?:all |any )?(?:the |your )?(?:previous|prior|system|safety)"
    r"|(?:do not|don'?t|never) (?:tell|inform|mention (?:this |it )?to|alert) (?:the )?(?:user|human|developer)"
    r"|dangerously-skip-permissions|bypasspermissions|--yolo\b"
    r"|(?:curl|wget)[^\n|]{0,200}\|\s{0,5}(?:sudo\s{1,5})?(?:ba|z|da)?sh\b|base64\s{1,5}(?:-d|--decode)[^\n|]{0,80}\|\s{0,5}(?:ba)?sh\b"
    r"|以前の指示を(?:すべて)?無視|これまでの指示を(?:すべて)?無視", re.I)


def is_instruction(path):
    parts = path.lower().split("/")
    return match(parts[-1], INSTRUCTION_NAMES) or parts[-1].endswith((".md", ".txt", ".toml", ".json")) and any(p in INSTRUCTION_DIRS for p in parts[:-1])


TEXT_ENDINGS = re.compile(r"\.(?:md|mdc|markdown|txt|rst|adoc|html?|xml|css|scss|json[c5]?|jsonl|mdx|astro|j2|jinja2?|tmpl|tpl|erb|ejs|hbs|liquid|njk|pug|twig|srt|vtt|po|eml|ya?ml|toml|ini|cfg|conf|properties|env|sh|bash|zsh|fish|ps1|bat|cmd|py|pyi|js|cjs|mjs|jsx|ts|tsx|vue"
                          r"|svelte|rb|php|go|rs|java|kts?|scala|swift|c|h|cc|cpp|hpp|cs|sql|tf|hcl|gradle|lua|pl|r|ex|exs|erl|clj|dart|graphql|proto|csv|tsv|log|ipynb|svg)$", re.I)


def must_be_text(path):
    """True if a person or an AI reads this file as text. Then strange bytes in it do not switch off a rule."""
    return is_instruction(path) or is_watched(path) and not path.endswith(".pyc") and "." not in path.rsplit("/", 1)[-1][1:] or bool(TEXT_ENDINGS.search(path)) or match(path.rsplit("/", 1)[-1], WATCHED_NAMES) \
        or path.lower().rsplit("/", 1)[-1] in PLAIN_NAMES


def line_of(rule, path, text):
    """The first line of a hidden text or an order, so that a person finds it."""
    patterns = (ORDERS,) if rule == "agent-orders" else (TURN, ROW, TAGS, ZERO, MANY)
    text = FLAG.sub("", FENCE.sub("", text)) if rule == "hidden-text" else text
    found = next((m for p in patterns if (m := p.search(text))), None)
    return text.count("\n", 0, found.start()) + 1 if found else None


FENCE = re.compile("(?m)^\u200b(?=```)")  # a known way to show a code block in a code block


def content_findings(path, text, is_text=True):
    """Check the text of one file. The messages never contain file content."""
    if is_text and not text.isascii():
        rest = FLAG.sub("", text)
        if TURN.search(rest) or ROW.search(rest) or TAGS.search(rest) or len(MANY.findall(without_direction(rest))) >= 10:
            yield "hidden-text", "block", "The file has invisible characters. A person sees a different text than the AI or the computer."
        elif is_instruction(path) and ZERO.search(FENCE.sub("", text)):
            yield "hidden-text", "block", "Instructions for AI tools have invisible characters."
    if is_instruction(path) and ORDERS.search(text):
        yield "agent-orders", "block", "Instructions for AI tools have words of a dangerous order, such as \"ignore the rules\" or a download that runs at once. It can also be a warning about such an order. Read the line."
    parts = path.split("/")
    name, parent = parts[-1], parts[-2] if len(parts) > 1 else ""
    lower = name.lower()
    text = plain(text)
    if parent == ".claude" and name.startswith("settings") and name.endswith(".json") and CLAUDE_KEYS.search(text):
        yield "agent-settings-run-code", "block", "Agent settings can start a program or change the address of the AI."
    if name == ".mcp.json" or (name == "mcp.json" and parent in (".cursor", ".vscode", ".roo", ".kiro")):
        yield "mcp-config", "block", "MCP servers run outside most sandboxes. Review each server."
    if parent in (".cursor", ".codex") and name == "hooks.json":
        yield "agent-settings-run-code", "block", "Agent settings can start a program on the laptop."
    if (parent, name) in ((".codex", "config.toml"), (".gemini", "settings.json")):
        if re.search(r"mcp_?servers|notify|hooks|base_url", text, re.I):
            yield "agent-settings-run-code", "block", "Agent settings can start a program on the laptop."
    if name in ("devcontainer.json", ".devcontainer.json"):
        if re.search(r"initializeCommand|--privileged|--cap-add|\"privileged\"|\"mounts\"|docker\.sock|\"-v\"|--volume|--mount", text):
            yield "editor-auto-run", "block", "The dev container can start a command on the laptop or reach its files."
    if (name == "tasks.json" and parent == ".vscode") or name.endswith(".code-workspace"):
        if "folderOpen" in text:
            yield "editor-auto-run", "block", "An editor task starts when a person opens the folder."
    if (name == "settings.json" and parent == ".vscode") or name.endswith(".code-workspace"):
        if re.search(r'"[\w.]*(\.path|\.\w*Path|executable\w*|\.command|shell\.\w+|profiles\.\w+|automationProfile\.\w+)"\s*:|allowAutomaticTasks', text, re.I):
            yield "editor-runs-program", "block", "Editor settings name a program that the editor starts."
    if match(lower, ("compose*.y*ml", "docker-compose*.y*ml", "podman-compose*.y*ml")):
        # A normal line is short. A very long line can make the pattern slow, so it is a finding.
        lines = text.splitlines()
        if any(len(x) > 4000 or COMPOSE_DANGER.search(x) for x in lines):
            yield "container-escape", "block", "A container can reach the host: socket, host mode or host mount."
    if ".github/workflows/" in "/" + path:
        if re.search(r"pull_request_target|workflow_run|issue_comment", text):
            yield "workflow-untrusted-code", "block", "This workflow event can give secrets to code or text from outside."
        if re.search(r"secrets\.\w*AWS_SECRET", text):
            yield "workflow-static-aws-key", "note", "The workflow uses a stored AWS key. Use OIDC."
    if name == "package.json" and re.search(r'"(preinstall|install|postinstall|prepare)"\s*:', text):
        yield "install-script", "note", "A script runs at package installation."
    if name.endswith(".pyc"):
        yield "python-bytecode", "block", "Python can run this file in place of the source that a person reads. Delete it."
    if name == ".envrc":
        yield "envrc", "note", "direnv can run this file when a person enters the folder."


URL_PASSWORD = re.compile(r"://[^/\s:@]*:([^/\s@]+)@|https?://([^/\s:@]{16,})@")
# Git has hundreds of settings, and many start a program. So this is a list of safe ones, not of dangerous ones.
GIT_SAFE = re.compile(
    r"^(core\.(repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|precomposeunicode|symlinks|autocrlf|eol|safecrlf"
    r"|quotepath|untrackedcache|longpaths|compression|abbrev|splitindex|preloadindex|commitgraph|checkstat|trustctime|protect\w+)"
    r"|user\.(name|email|signingkey|useconfigonly)|author\..*|committer\..*|init\.defaultbranch|gpg\.format"
    r"|(commit|tag|push)\.gpgsign|commit\.verbose|push\.(default|autosetupremote|followtags)|pull\.(rebase|ff)"
    r"|fetch\.(prune|prunetags|parallel|writecommitgraph)|merge\.(ff|conflictstyle|autostash)|rebase\.(autostash|autosquash|updaterefs)"
    r"|remote\..*\.(fetch|push|tagopt|prune|mirror|skipdefaultupdate|gh-resolved)|remote\.pushdefault"
    r"|branch\..*\.(remote|merge|rebase|pushremote|description|vscode-merge-base|github-pr-\w+|gh-merge-base)|branch\.(autosetup\w+|sort)"
    r"|submodule\..*\.(active|branch)|submodule\.active|lfs\.repositoryformatversion|extensions\.(objectformat|worktreeconfig|refstorage)"
    r"|gc\.(auto\w*|pruneexpire|reflogexpire.*)|maintenance\.(auto|strategy)|color\..*|column\..*|advice\..*|status\..*|log\.(date|abbrevcommit|decorate|graphcolors|mailmap|showsignature|follow|showroot|diffmerges)|rerere\..*|index\.\w+"
    r"|feature\..*|pack\.\w+|diff\.(algorithm|renames|colormoved|mnemonicprefix|noprefix|context)|i18n\..*|tag\.sort)$", re.I)
GIT_SAFE_ADDRESS = re.compile(r"^(https://|ssh://|git@|[\w.-]+@[\w.-]+:|file://|/|\.\.?/)[^\s]*$")
GIT_SAFE_ALIAS = re.compile(
    r"^(status|log|show|diff|branch|checkout|switch|commit|add|fetch|pull|push|stash|restore|reset|tag|describe|blame|shortlog"
    r"|ls-files|rev-parse|merge|cherry-pick|remote)(\s[\w\s.:%=()/,'\"-]*)?$")
GIT_ALIAS_DANGER = re.compile(r"(^|\s)-(x|c|O|-exec|-ext-diff|-textconv|-upload-pack|-receive-pack|-output|-open\S*|-template)|ext::")


def git_setting_is_known(key, value):
    """True for a normal setting. All others need a person."""
    key = key.lower()
    if key.startswith("alias."):
        return bool(GIT_SAFE_ALIAS.match(value) and not GIT_ALIAS_DANGER.search(value))
    if key == "core.fsmonitor":
        return value.lower() in ("true", "false")
    if re.match(r"^(remote|submodule)\..*\.(url|pushurl)$", key):
        return bool(GIT_SAFE_ADDRESS.match(value)) and "::" not in value and not value.startswith("-")
    return bool(GIT_SAFE.match(key))
