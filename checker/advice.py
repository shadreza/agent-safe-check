"""Resolutions for each type of finding. The first option is the most secure one.

The steps for each provider come from their documents and general knowledge. They were not tested here.
"""
import re
from collections import namedtuple

Option = namedtuple("Option", "title how good bad")
Group = namedtuple("Group", "title danger first options")

PROVIDERS = (  # (pattern of the rule name, provider, where to cancel)
    (r"^aws", "AWS", "IAM, Users, Security credentials: make the key inactive, look at its last use, then delete it."),
    (r"github", "GitHub", "Settings, Developer settings, Personal access tokens: delete the token. Then read the security log."),
    (r"gitlab", "GitLab", "Preferences, Access tokens: revoke the token."),
    (r"stripe", "Stripe", "Dashboard, Developers, API keys: roll the key and let the old one end now."),
    (r"slack.*webhook", "Slack", "The settings of the Slack app, Incoming Webhooks: remove the webhook and make a new one."),
    (r"slack", "Slack", "The settings of the Slack app, OAuth and Permissions: revoke the tokens."),
    (r"gcp|google|firebase", "Google", "Google Cloud console, APIs and Services, Credentials: delete the key."),
    (r"azure", "Azure", "The storage account or app registration: make a new key, then remove the old one."),
    (r"anthropic", "Anthropic", "Claude Console, API keys: delete the key. For a subscription token, end the session in the account settings."),
    (r"openai", "OpenAI", "Platform settings, API keys: revoke the key."),
    (r"sendgrid", "SendGrid", "Settings, API Keys: delete the key."),
    (r"twilio", "Twilio", "Console, Account, API keys and tokens: make a second auth token and promote it."),
    (r"telegram", "Telegram", "Send /revoke to BotFather."),
    (r"^npm", "npm", "Access Tokens in the account: delete the token."),
    (r"mailgun", "Mailgun", "API security: delete the key."),
    (r"datadog", "Datadog", "Organization settings, API keys: revoke the key."),
)

GROUPS = {
    "cloud": Group(
        "Cloud keys (AWS, Google, Azure)",
        "A person with this key can use the cloud account: read data, delete servers, or make a large bill.",
        "Cancel the key now. Read the access log of the cloud account to see if a stranger used it.",
        [Option("Have no stored key", "People sign in with SSO and MFA. Servers get a role. GitHub or GitLab gets a short pass with OIDC.",
                "There is no key that can leak. Access ends by itself.", "It needs setup time in the cloud account."),
         Option("Keep a key that can do one thing only, in AWS Parameter Store or Secrets Manager", "The app reads it at the start with its role. The key has only the rights that the app needs.",
                "The code has no secret, and each read is in the log.", "A stored key still exists. Change it regularly."),
         Option("Put the key in a file outside the project", "For example in ~/.aws with SSO profiles. Never in the project folder.",
                "Quick. The agent room does not see it.", "It protects one laptop only. Other programs of the user can read it.")]),
    "api": Group(
        "Keys of other services",
        "A person with this key can act as your company in that service. Some services also cost money for each request.",
        "Cancel the key at the provider now. Then make a new one with the smallest rights and a spending limit.",
        [Option("Store the new key in AWS Parameter Store as a SecureString", "The app reads it at the start with its role. Use a different key for development, test and production.",
                "The key is not in the code, not on laptops, and each read is in the log.", "The app needs a small change to read it."),
         Option("Use the secret store of the platform", "For example GitHub environments, GitLab protected variables, or the settings of the hosting service.",
                "Little work.", "Each person who can change the pipeline can get the key."),
         Option("Put a test key in the start file of agent-safe-room", "The app room gets it in memory. The agent gets only the address of the app.",
                "Good for daily work with an AI agent.", "For development keys only. Never use a production key.")]),
    "password": Group(
        "Passwords and database access",
        "A person who can reach the server can sign in. Each copy of the code has the password.",
        "Change the password on the server now. If the same password is used in a different place, change it there too.",
        [Option("Have no password", "Use IAM database authentication, SSO, or a role. The server gives a short pass.",
                "There is no password that can leak.", "Not each server can do this."),
         Option("Let AWS Secrets Manager make and change the password", "The app reads it at the start with its role. Rotation is automatic.",
                "No person knows the password, and an old copy stops working.", "A small cost for each secret."),
         Option("Use a random password from the settings", "Read it from the environment. AWS Parameter Store keeps it. In development, agent-safe-room makes a new random one for each run.",
                "Little work. Good for old applications.", "A person must change it by hand.")]),
    "pipeline": Group(
        "Secrets in pipelines and container files",
        "Pipelines have strong rights. Each person who can read the project, or a container image, can take the secret.",
        "Cancel the secret now, because pipeline logs and images can have copies.",
        [Option("Use OIDC, so that the pipeline has no secret", "The cloud account trusts one project and one branch, and gives a pass for some minutes.",
                "There is nothing to steal from the pipeline.", "It works only with services that accept OIDC."),
         Option("Use a protected environment for the secret", "Only the main branch can read it, after a person approves. For a container build, use a build secret, not ARG or ENV.",
                "It works with each service.", "The secret still exists. Change it regularly."),
         Option("Use normal pipeline variables", "Mark them as masked and protected.", "Quick.", "A changed pipeline file can print the value.")]),
    "private-key": Group(
        "Private keys",
        "A person with this file can act as your server or sign in to it.",
        "Make a new key pair. Remove the old public key from each server and service.",
        [Option("Do not use a key file", "For servers, use AWS Session Manager with SSO. For signing, use AWS KMS: the key never leaves it.",
                "No file can leak, and each use is in the log.", "It needs setup in AWS."),
         Option("Keep the new key in a password manager with an SSH agent, or on a hardware key", "The program asks for the key at each use.",
                "The file is not on the disk.", "Each person needs the setup."),
         Option("Keep the file outside the project with a passphrase", "For example in ~/.ssh.", "Quick.", "A program of the same user can copy the file.")]),
    "text": Group(
        "Secrets in documents, comments and logs",
        "Everybody who can read the document can use the secret. An AI agent reads documents first.",
        "Change the secret now. Then remove it from the text.",
        [Option("Give each person an own account with SSO", "The document says who gives access. It has no password.",
                "You can stop the access of one person, and the log shows names.", "The service must support it."),
         Option("Keep it in the password manager of the company", "The document has a link to the entry, not the value.",
                "Little work. You control who can read it.", "A shared password does not show who used it."),
         Option("Delete the text", "Use this if the account is not necessary. For logs, stop the program from writing the value.",
                "No secret, no work later.", "Only if nobody needs it.")]),
    "browser": Group(
        "Keys in web pages and mobile apps",
        "Each visitor can read this key in the browser or in the app package. It is public already.",
        "Find out if the key is made for browsers. If not, cancel it now.",
        [Option("Move the call to your server", "The page asks your server. Only the server has the key, and it has a limit for each user.",
                "The visitor never gets the key.", "The server needs a new small endpoint."),
         Option("Give the visitor a short pass", "Your server makes a pass for one user and some minutes.",
                "Good for uploads and live connections.", "The provider must support it."),
         Option("Limit the key", "Only for keys that are made for browsers: permit your own domain and one service, and set a spending limit. Then record it as false-positive.",
                "Little work.", "A person can still copy the key and use up the limit.")]),
    "test": Group(
        "Secrets in tests and examples",
        "A real secret in a test is the same danger as in the code. A fake one costs time at each check.",
        "Find out if the value works in a real system. If it does, cancel it now.",
        [Option("Make the value at run time", "The test makes a random value for each run.", "Nothing to store, and no alarm.", "Recorded answers of servers need cleaning."),
         Option("Use a clear placeholder", "For example change-me or ${API_KEY}.", "Easy to read.", "Not possible if the test needs the correct format."),
         Option("Record a decision", "A person writes that the value is fake: false-positive, with an end date.", "No change in the code.", "The decision is for one value only.")]),
    "build": Group(
        "Secrets in a build folder",
        "A build can copy a key from a settings file into its result. An agent can read it there. If you publish the build, each user can read it too.",
        "Look at the certain ones. If a real key is there, cancel it, and find out why the build has it.",
        [Option("Delete the build folder before the agent starts, and repair the build", "For example: cargo clean, or delete dist. Then change the build so that the program reads the key when it starts, not when it is built.",
                "The key is not in the result, and also not in the published program.", "The next build needs more time."),
         Option("Give the agent a clean copy", "Run agent-safe clean-copy PROJECT. If the project uses Git, the copy has only the files that Git has, so no build folder.",
                "Quick, and the project does not change.", "A real key in a published build stays there. You must still cancel it."),
         Option("Record one decision", "If a person looked, and all are false.", "Quick.", "A new build can need a new decision.")]),
    "vendor": Group(
        "Possible secrets in the code of other people",
        "This is a copy of a public package. A real secret of your company is not probable here, but it is possible.",
        "Look at one or two examples of each folder.",
        [Option("Remove the copy from the project", "Let the package manager install the package at build time, with a lock file.",
                "Less code to check, and updates are easy.", "The build needs a small change."),
         Option("Record one decision for the folder", "Use the command below the table. It has all IDs of the folder.", "Quick.", "New values in the folder need a new decision.")]),
    "file": Group(
        "Secret files in the project folder",
        "An AI agent can read each file in the folder, also a file that Git ignores.",
        "Move the file out of the project. If the file was ever in Git, in a chat or in an AI session, change its values too.",
        [Option("Replace the file", "Put the values in AWS Parameter Store. The app reads them at the start. The project keeps only .env.example with names and no values.",
                "No laptop has the values.", "The app needs a small change."),
         Option("Use the start file of agent-safe-room", "The start file names the values. The room makes random ones, or reads development values from AWS, and keeps them in memory.",
                "Good for daily work with an AI agent. No change in the app.", "For development only."),
         Option("Move the file to a folder outside the project", "For example ~/.config/PROJECT/.env, with permission 600.",
                "Quick.", "Without the agent room, an agent of the same user can still read it.")]),
    "history": Group(
        "Secrets in the Git history",
        "A deleted file is still in the history. Each clone has it, and an agent can read it with one command.",
        "Cancel the secret. This is the only real repair, because you cannot delete the copies of other people.",
        [Option("Cancel the secret, then clean the history", "Use git filter-repo, force the push, and let each person make a new clone. Then ask the Git provider to delete old copies.",
                "The value does not work, and new clones do not have it.", "All people must stop their work for a short time. Pull requests can break."),
         Option("Cancel the secret and keep the history", "Then record the decision: revoked.",
                "Almost no work. A cancelled key is only text.", "\"Not used any more\" is not the same as cancelled. Look at the provider. The checker shows it again when the decision ends."),
         Option("Give the agent a clean copy", "Cancel the secret. Then run agent-safe clean-copy PROJECT. The copy has no history and no found secret.",
                "The agent can start today, and the project does not change.", "You must bring the changes back as a patch.")]),
    "command": Group(
        "Files that can start a program or open the laptop",
        "This file can run a command on the laptop or give a container too many rights. An agent, or a stranger, can use it to leave the room.",
        "Do not open the project in an editor or with an agent before a person reads this file.",
        [Option("Remove the file or the setting", "Most projects work without it.", "No risk stays.", "Some people must start a tool by hand."),
         Option("Use it only in the room", "Run the program in a container that has no access to the laptop.", "The tool still works.", "It needs a small setup."),
         Option("Read it, and record a decision", "A person reads each line and writes: reviewed. A change of the file cancels the decision.", "No change in the project.", "It depends on the care of the reader.")]),
    "structure": Group(
        "Parts that the checker cannot trust or read",
        "The checker cannot promise that this part has no secret.",
        "Examine this part first. An unknown part is not a safe part.",
        [Option("Remove it from the project", "Delete the link, the large file or the inner repository, if nobody needs it.", "The checker can read all that stays.", "Be sure that nobody needs it."),
         Option("Check it separately", "Run the report for the inner repository, or for the target of the link.", "Nothing is lost.", "Two reports to read."),
         Option("Read it, and record a decision", "A person writes: reviewed.", "No change in the project.", "It depends on the care of the reader.")]),
}
GROUPS["orders"] = Group(
    "Hidden text and dangerous orders for AI tools",
    "An AI agent follows text that it reads. A stranger can hide an order in a file, and the agent does it with your rights.",
    "Do not open the project with an AI tool. Find out who added the text, with git log.",
    [Option("Remove the text", "Delete the invisible characters or the order. An editor that shows control characters helps.", "The order is gone.", "None."),
     Option("Leave the file out of the copy for the agent", "Use agent-safe clean-copy, and delete the file there.", "The project does not change.", "The agent does not get the normal instructions in the file."),
     Option("Read it, and record a decision", "A person writes: reviewed. Some documents explain such orders and are harmless.", "No change in the project.", "It depends on the care of the reader.")])
ORDER = ("orders", "cloud", "api", "password", "private-key", "pipeline", "browser", "text", "file", "history", "test", "build", "vendor", "command", "structure")

PIPELINE = re.compile(r"(^|/)(\.github|\.circleci|\.gitlab-ci[^/]*|jenkins[^/]*|bitbucket-pipelines\.yml|azure-pipelines\.yml|buildspec[^/]*|dockerfile[^/]*|containerfile[^/]*|[^/]*\.dockerfile)(/|$)", re.I)
BUILD = re.compile(r"^((?:.*?/)?(?:target|dist|build|out|obj|\.next|\.nuxt|\.output|\.svelte-kit|DerivedData))/")  # the first build folder in a path
VENDOR = re.compile(r"(^|/)(vendor|vendors|node_modules|bower_components|third[_-]?party|site-packages|dist-packages|[^/]+\.(dist|egg)-info|Pods)/", re.I)
TEXT = re.compile(r"^\((commit|branch)|\.(md|markdown|txt|rst|adoc|log|html?|eml|csv|ipynb)$|(^|/)(docs?|wiki|notes?)/", re.I)
TEST = re.compile(r"(^|/)(tests?|spec|specs|__tests__|e2e|cypress|fixtures?|testdata|cassettes?|mocks?)(/|$)|[._-](test|spec)\.\w+$|(^|/)test_[^/]*$", re.I)
BROWSER = re.compile(r"(^|/)(frontend|client|web|www|public|mobile|ios|android)/|\.(vue|svelte|jsx|tsx|swift|kt|dart)$|google-services\.json$|GoogleService-Info\.plist$", re.I)


NAMES = {"hidden-text": "Invisible characters", "agent-orders": "Dangerous order for AI tools", "text-sentence": "Password or key in a sentence", "text-table": "Password in a table", "text-login-call": "User and password in code",
         "text-sql": "Password in SQL", "text-encoded": "Encoded password or key", "text-field": "Password or key in a field", "text-header": "Key in a header",
         "text-address": "Key in an address", "text-setting": "Password or key in a setting", "text-command": "Password in a command",
         "text-random": "Random text that can be a key", "random-list": "A long list of random texts", "text-access-code": "Password in code that checks or encrypts", "weak-password": "Weak password",
         "generic-password": "Password in a setting", "generic-api-key": "Key in a setting", "generic-credential-uri": "Password in an address",
         "settings-file": "Settings file without secrets", "secret-file": "Secret file", "secret-file-in-history": "Secret file", "archive-not-read": "Archive that was not read fully"}


def name_of(rule):
    """A rule name in plain words: github-pat becomes "Github pat"."""
    return NAMES.get(rule) or (rule or "").replace("-", " ").capitalize()


def provider(rule):
    return next(((name, where) for pattern, name, where in PROVIDERS if re.search(pattern, rule or "", re.I)), None)


def group_of(finding):
    """The group of resolutions for one finding."""
    rule, kind, places = finding["rule"] or "", finding["kind"], finding["places"]
    now = [p for p in places if not p.get("commit")]
    if finding.get("build"):
        return "build"
    if kind == "secret" and not finding.get("sure", True) and all(VENDOR.search(p["file"]) for p in places):
        return "vendor"
    if kind == "secret-file":
        return "file"
    if kind == "secret-file-history" or not now:
        return "history"
    if rule in ("hidden-text", "agent-orders"):
        return "orders"
    if kind == "risk":
        return "structure" if rule in ("link-outside-project", "large-file-not-read", "archive-not-read", "nested-repository", "git-folder-elsewhere") else "command"
    file = now[0]["file"]
    if rule.startswith("private-key") or re.search(r"\.(pem|key|p12|pfx|ppk|jks)$", file, re.I):
        return "private-key"
    if re.match(r"aws|gcp|azure", rule):
        return "cloud"
    if PIPELINE.search(file):
        return "pipeline"
    if TEST.search(file):
        return "test"
    if TEXT.search(file):
        return "text"
    if BROWSER.search(file) and not re.search(r"password", rule):
        return "browser"
    if provider(rule):
        return "api"
    if re.search(r"password|uri|url|sql|login|credential|table|command|sshpass|basic", rule):
        return "password"
    return "password" if rule in ("text-setting", "text-sentence", "text-access-code") else "api"
