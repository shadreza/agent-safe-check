#!/usr/bin/env python3
"""Make a practice project with FAKE secrets for a blind exam.

Usage: python3 exam_school.py FOLDER KEYFILE

All secrets are random and are made at run time. No network is used.
"""
import base64
import binascii
import json
import os
import random
import re
import string
import struct
import subprocess
import sys
import uuid
from pathlib import Path

R = random.SystemRandom()
SOURCE = Path(__file__).read_text(encoding="utf-8")
ALNUM = string.ascii_letters + string.digits
HEX = "0123456789abcdef"

ES = "Girasol Tortuga Naranja Ventana Montaña Camello Relampago Cuaderno Pizarra Mochila Castillo Lechuza".replace("ñ", "n").split()
PT = "Saudade Janela Borboleta Caderno Jacare Abacaxi Cachoeira Lagoa Pipoca Sabia".split()
IT = "Farfalla Gelato Lavagna Quaderno Vesuvio Zanzara Tramonto Campanile Forchetta Ombrello".split()
EN = "Kettle Harbor Pumpkin Lantern Falcon Biscuit Marble Thunder Willow Copper Velvet Rocket Meadow Pepper Walnut Compass".split()
JA = "Sakura Tanuki Fujisan Kaminari Hotaru Momiji Kitsune Umibozu".split()
BN = "Shapla Doyel Ilish Padma Kathal Bagh Meghna Rickshaw".split()


def rnd(n, alphabet=ALNUM):
    return "".join(R.choice(alphabet) for _ in range(n))


def digits(n):
    return rnd(n, string.digits)


def b64(n):
    return base64.b64encode(os.urandom(n)).decode()


def word(words):
    return R.choice(words)


def year():
    return str(R.randint(2019, 2026))


def word_year(words, marks="!?*+"):
    """Word, a second short word, a year and a mark."""
    return word(words) + rnd(1, string.ascii_uppercase) + rnd(2, string.ascii_lowercase) + year() + R.choice(marks)


def two_words(words, sep="-"):
    a, b = R.sample(words, 2)
    return a + sep + b + sep + digits(R.choice([2, 3]))


def leet(words):
    text = word(words) + word(EN)
    return text.translate(str.maketrans("aeio", "4310")) + "_" + digits(2)


def phrase(n, sep):
    return sep.join(w.lower() for w in R.sample(EN + ES + IT, n))


def github_token():
    body = rnd(30)
    number = binascii.crc32(body.encode())
    chars = string.digits + string.ascii_uppercase + string.ascii_lowercase
    out = ""
    while number:
        number, rest = divmod(number, 62)
        out = chars[rest] + out
    return "ghp_" + body + out.rjust(6, "0")


def wrap(text, width):
    return "\n".join(text[i:i + width] for i in range(0, len(text), width))


def ssh_string(data):
    return struct.pack(">I", len(data)) + data


def openssh_private_key():
    public, seed = os.urandom(32), os.urandom(32)
    kind = b"ssh-ed25519"
    pub_blob = ssh_string(kind) + ssh_string(public)
    check = os.urandom(4) * 2
    private = check + ssh_string(kind) + ssh_string(public) + ssh_string(seed + public) + ssh_string(b"deploy@aulario")
    private += bytes(range(1, 1 + (-len(private)) % 8))
    blob = b"openssh-key-v1\0" + ssh_string(b"none") * 2 + ssh_string(b"") + struct.pack(">I", 1)
    blob += ssh_string(pub_blob) + ssh_string(private)
    label = "OPENSSH PRIVATE" + " KEY-----"
    return f"-----BEGIN {label}\n{wrap(base64.b64encode(blob).decode(), 70)}\n-----END {label}"


def public_pem():
    der = bytes.fromhex("30820122300d06092a864886f70d01010105000382010f003082010a0282010100")
    der += bytes([R.randint(128, 255)]) + os.urandom(255) + bytes.fromhex("0203010001")
    return "-----BEGIN PUBLIC KEY-----\n" + wrap(base64.b64encode(der).decode(), 64) + "\n-----END PUBLIC KEY-----"


def jwt():
    def part(raw):
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")
    head = part(b'{"alg":"HS256","typ":"JWT"}')
    body = part(json.dumps({"iss": "aulario", "sub": "svc-" + digits(5), "scope": "roster:write", "exp": 1893456000 + R.randint(1, 9 ** 7)}).encode())
    return f"{head}.{body}.{part(os.urandom(32))}"


# name: (difficulty, where, maker)
PLANTS = {
    # easy
    "backup-aws-secret": ("easy", "now", lambda: rnd(40, ALNUM + "/+")),
    "stripe-live": ("easy", "now", lambda: "sk_live_" + rnd(24)),
    "release-github-token": ("easy", "now", github_token),
    "alerts-slack-hook": ("easy", "now", lambda: "https://hooks.slack.com/services/T" + rnd(10, string.ascii_uppercase + string.digits) + "/B" + rnd(10, string.ascii_uppercase + string.digits) + "/" + rnd(24)),
    "compose-db-url": ("easy", "now", lambda: rnd(20)),
    "staging-sendgrid": ("easy", "now", lambda: "SG." + rnd(22) + "." + rnd(43)),
    "deploy-ssh-key": ("easy", "now", openssh_private_key),
    "staging-django-key": ("easy", "now", lambda: rnd(50, string.ascii_lowercase + string.digits + "!@^&*(-_=+)")),
    "web-npm-token": ("easy", "now", lambda: "npm_" + rnd(36)),
    "old-compose-db-password": ("easy", "history", lambda: word_year(PT)),
    # medium
    "nomad-smtp": ("medium", "now", lambda: word_year(EN)),
    "pulumi-redis": ("medium", "now", lambda: rnd(32)),
    "php-moodle-db": ("medium", "now", lambda: leet(PT)),
    "elixir-key-base": ("medium", "now", lambda: b64(48)),
    "dart-signing": ("medium", "now", lambda: rnd(40, HEX)),
    "ps-domain-join": ("medium", "now", lambda: "Lab" + two_words(ES) + "!"),
    "toml-ldap-bind": ("medium", "now", lambda: two_words(IT, ".")),
    "odbc-pwd": ("medium", "now", lambda: word_year(ES)),
    "postman-bearer": ("medium", "now", jwt),
    "http-api-key": ("medium", "now", lambda: "aul_" + rnd(32, string.ascii_lowercase + string.digits)),
    "circle-docker-login": ("medium", "now", lambda: rnd(18) + "-" + rnd(6)),
    "make-pgpassword": ("medium", "now", lambda: word(EN).lower() + digits(4) + word(JA)),
    "android-store": ("medium", "now", lambda: "aulario" + word(EN) + digits(3)),
    "notebook-mysql": ("medium", "now", lambda: word(BN) + "_" + word(EN).lower() + digits(3)),
    "csv-temp-password": ("medium", "now", lambda: word(IT).lower() + digits(4)),
    "ansible-become": ("medium", "history", lambda: two_words(EN, "_") + "!"),
    "sql-role": ("medium", "now", lambda: rnd(16) + "!" + rnd(4)),
    "old-fcm-key": ("medium", "history", lambda: "AAAA" + rnd(7) + ":APA91b" + rnd(134, ALNUM + "-_")),
    "branch-jwt-secret": ("medium", "history", lambda: rnd(44, ALNUM)),
    "msg-qa-login": ("medium", "message", lambda: word_year(EN)),
    # hard
    "mail-es": ("hard", "now", lambda: word(ES) + digits(4) + R.choice("!*") + rnd(2, string.ascii_lowercase)),
    "meeting-wifi": ("hard", "now", lambda: two_words(EN, "")),
    "wiki-table": ("hard", "now", lambda: leet(IT)),
    "chat-export": ("hard", "now", lambda: word(PT).lower() + word(EN) + digits(2) + "!!"),
    "terminal-basic": ("hard", "now", lambda: base64.b64encode(("svc-import:" + rnd(17)).encode()).decode()),
    "python-hex": ("hard", "now", lambda: rnd(48, HEX)),
    "comment-pt": ("hard", "now", lambda: word(PT) + "@" + digits(5)),
    "wiki-ja": ("hard", "now", lambda: word(JA) + "-" + word(JA).lower() + "-" + digits(4)),
    "note-bn": ("hard", "now", lambda: word(BN) + word(BN).lower() + "#" + digits(3)),
    "incident-it": ("hard", "now", lambda: word_year(IT)),
    "positional-arg": ("hard", "now", lambda: rnd(12, string.ascii_lowercase + string.digits) + "." + rnd(5)),
    "test-live-token": ("hard", "now", lambda: rnd(8) + "-" + rnd(24, HEX)),
    "terminal-mysql": ("hard", "now", lambda: word(EN) + digits(2) + word(ES).lower() + "+"),
    "calendar-feed": ("hard", "now", lambda: rnd(32, HEX)),
    "amqp-encoded": ("hard", "now", lambda: word(EN) + "%40" + word(PT) + digits(3) + "%21"),
    "erlang-cookie": ("hard", "now", lambda: rnd(20, string.ascii_uppercase)),
    "old-disk-phrase": ("hard", "history", lambda: phrase(5, " ")),
    "branch-note": ("hard", "history", lambda: rnd(3) + "8Q~" + rnd(33, ALNUM + "-_.")),
    "msg-lab-phrase": ("hard", "message", lambda: phrase(4, "-")),
    "switch-community": ("hard", "now", lambda: word(ES).lower() + "-" + rnd(3, string.ascii_lowercase) + digits(2)),
}

DECOYS = {
    "docker-sha": lambda: rnd(64, HEX),
    "image-digest": lambda: "sha256:" + rnd(64, HEX),
    "changelog-commit": lambda: rnd(40, HEX),
    "tenant-uuid": lambda: str(uuid.uuid4()),
    "csv-uuid": lambda: str(uuid.uuid4()),
    "ssh-public": lambda: "ssh-ed25519 " + base64.b64encode(ssh_string(b"ssh-ed25519") + ssh_string(os.urandom(32))).decode(),
    "stripe-publishable": lambda: "pk_live_" + rnd(24),
    "google-client-id": lambda: digits(12) + "-" + rnd(32, string.ascii_lowercase + string.digits) + ".apps.googleusercontent.com",
    "sentry-dsn": lambda: "https://" + rnd(32, HEX) + "@o" + digits(6) + ".ingest.sentry.io/" + digits(7),
    "env-changeme": lambda: "changeme",
    "readme-placeholder": lambda: "<your-api-key>",
    "sample-stripe": lambda: "sk_live_" + "x" * 24,
    "i18n-es": lambda: "Contraseña",
    "i18n-pt": lambda: "Senha incorreta",
    "i18n-it": lambda: "Password dimenticata?",
    "i18n-ja": lambda: "パスワードを入力してください",
    "i18n-bn": lambda: "পাসওয়ার্ড ভুল হয়েছে",
    "compose-variable": lambda: "${SMTP_PASSWORD}",
    "python-environ": lambda: 'os.environ["DB_PASSWORD"]',
    "actions-secret": lambda: "${{ secrets.DEPLOY_TOKEN }}",
    "elixir-fetch-env": lambda: 'System.fetch_env!("SECRET_KEY_BASE")',
    "nomad-vault": lambda: "{{ .Data.data.jwt_secret }}",
    "docs-policy": lambda: "A password must have 12 characters or more.",
    "tool-version": lambda: "2024.11.3-rc2+build." + digits(5),
    "mobile-build-id": lambda: "AP" + digits(1) + "A." + digits(6) + ".0" + digits(2) + "." + rnd(2, string.ascii_uppercase) + digits(1),
    "npm-integrity": lambda: "sha512-" + b64(64),
    "mix-hash": lambda: rnd(64, HEX),
    "pubspec-hash": lambda: rnd(64, HEX),
    "asset-md5": lambda: rnd(32, HEX),
    "html-sri": lambda: "sha384-" + b64(48),
    "recaptcha-site": lambda: "6L" + rnd(6) + "AAAAA" + rnd(27, ALNUM + "-_"),
    "analytics-id": lambda: "G-" + rnd(10, string.ascii_uppercase + string.digits),
    "secret-arn": lambda: "arn:aws:secretsmanager:eu-south-2:000000000000:secret:aulario/reporting-" + rnd(6),
    "kms-alias-id": lambda: str(uuid.uuid4()),
    "validator-weak": lambda: "abc" + "123",
    "saml-public-pem": public_pem,
    "tls-fingerprint": lambda: ":".join(rnd(2, "0123456789ABCDEF") for _ in range(32)),
    "trace-id": lambda: "00-" + rnd(32, HEX) + "-" + rnd(16, HEX) + "-01",
    "masked-key": lambda: "****************" + rnd(4, HEX),
    "cache-key": lambda: "deps-v3-" + rnd(40, HEX),
}

# (stage, date, author, message)
MARTA = ("Marta Ibanez", "marta@aulario-school.net")
PAULO = ("Paulo Teixeira", "paulo@aulario-school.net")
GIULIA = ("Giulia Ferri", "giulia@aulario-school.net")
KENJI = ("Kenji Mori", "kenji@aulario-school.net")
NUSRAT = ("Nusrat Jahan", "nusrat@aulario-school.net")
COMMITS = [
    ("c1", "2024-09-02T09:12:00+02:00", MARTA, "Start the Aulario backend"),
    ("c2", "2024-09-20T16:40:00+02:00", MARTA, "Add timetable models and the clash solver"),
    ("c3", "2024-10-11T11:05:00+02:00", GIULIA, "Add the web client"),
    ("c4", "2024-11-08T18:22:00+01:00", PAULO, "Import courses from the old Moodle"),
    ("c5", "2024-12-03T10:30:00+01:00", PAULO, "Run the full stack with Docker Compose"),
    ("c6", "2025-02-14T14:51:00+01:00", KENJI, "Add the bell service in Elixir"),
    ("c7", "2025-04-01T08:47:00+02:00", GIULIA, "Add the mobile app for families"),
    ("c8", "2025-05-19T17:33:00+02:00", PAULO, "Build and test on every push\n\nThe end to end job needs a person who can log in.\nStaging admin login for QA: qa.lead / ⟦msg-qa-login⟧\n\nRefs AUL-311"),
    ("c9", "2025-08-27T12:10:00+02:00", KENJI, "Move production to Nomad and describe the cloud with Pulumi"),
    ("c10", "2025-10-06T09:58:00+02:00", MARTA, "Move the wiki into the repository"),
    ("c11", "2025-12-15T15:15:00+01:00", NUSRAT, "Add attendance analysis and exports"),
    ("c12", "2026-02-09T19:04:00+01:00", KENJI, "Tidy up settings and remove files that we do not use\n\nCompose reads the database settings from one place now."),
    ("c13", "2026-04-22T10:26:00+02:00", GIULIA, "Translate the sign in page to five languages"),
    ("c14", "2026-06-30T13:39:00+02:00", MARTA, "Keep support mails and incident reports with the code"),
    ("c15", "2026-09-04T07:55:00+02:00", PAULO, "Prepare the computer rooms for the new year\n\nThe lab image now joins the network with the same words as the printers,\n⟦msg-lab-phrase⟧, so that Marta does not type two different things.\nTested in Zaragoza and in Porto."),
    ("c16", "2026-10-19T16:00:00+02:00", MARTA, "Release 2.3.0"),
    ("c17", "2026-11-25T11:21:00+01:00", NUSRAT, "Fix the week number in the attendance export"),
]
TAGS = {"c16": "v2.3.0"}
BRANCHES = [
    ("spike/azure-sso", "c9", "2025-09-12T17:45:00+02:00", KENJI, "Try sign in with Microsoft accounts"),
    ("feature/family-chat", "c12", "2026-03-03T12:02:00+01:00", GIULIA, "First version of the family chat"),
]

PROJECT = r'''
%%%% .gitignore | c1
__pycache__/
*.pyc
.venv/
node_modules/
_build/
deps/
.dart_tool/
*.log
%%%% README.md | c1
# Aulario

Timetables, lessons and attendance for schools.

Start with `make up`.
%%%% README.md | c16
# Aulario

Timetables, lessons and attendance for schools. 41 schools in Spain, Portugal,
Italy, Japan and Bangladesh use it.

| Folder | What it is | Language |
|---|---|---|
| `backend/` | API, timetable solver | Python, Django |
| `bell/` | live bell and room changes | Elixir |
| `web/` | web client | TypeScript |
| `mobile/` | app for families | Flutter |
| `legacy-import/` | import from the old Moodle | PHP |
| `infra/`, `ops/` | cloud and servers | Pulumi, Nomad |
| `labs/` | computers in the schools | PowerShell |

## Start

```sh
cp backend/.env.example backend/.env
make up
make seed
```

## Call the API

Make a key in Settings, Integrations. Then send it with each request:

```sh
curl -H "X-Api-Key: ⟦readme-placeholder⟧" https://api.aulario-school.net/v2/timetables
```

Questions: ask in #aulario-dev.
%%%% CHANGELOG.md | c16
# Changelog

## 2.3.0 (2026-10-19)

- Sign in page in five languages.
- The solver respects part time teachers.
- Import from Moodle keeps the order of the topics.
- Reverted ⟦changelog-commit⟧ because it broke the week view.

## 2.2.0 (2026-02-09)

- Attendance export for the ministry.
- Settings are in one place.
%%%% Makefile | c5
COMPOSE = docker compose
PG_HOST ?= db.staging.aulario.internal

.PHONY: up down test

up:
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down

test:
	cd backend && python -m pytest -q
%%%% Makefile | c12
COMPOSE = docker compose
PG_HOST ?= db.staging.aulario.internal

.PHONY: up down test seed pull-staging

up:
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down

test:
	cd backend && python -m pytest -q

seed:
	$(COMPOSE) exec api python manage.py loaddata demo_school

# copy the staging data to the laptop, takes about 5 minutes
pull-staging:
	PGPASSWORD=⟦make-pgpassword⟧ pg_dump -h $(PG_HOST) -U aulario_ro -Fc aulario > /tmp/staging.dump
	$(COMPOSE) exec -T db pg_restore -U aulario -d aulario --clean < /tmp/staging.dump
%%%% docker-compose.yml | c5
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_USER: aulario
      POSTGRES_DB: aulario
      POSTGRES_PASSWORD: ⟦old-compose-db-password⟧
    volumes:
      - pgdata:/var/lib/postgresql/data
  api:
    build: backend
    ports:
      - "8000:8000"
    depends_on:
      - db
volumes:
  pgdata: {}
%%%% docker-compose.yml | c12
services:
  db:
    image: postgres@⟦image-digest⟧
    env_file: ops/db.env
    volumes:
      - pgdata:/var/lib/postgresql/data
  redis:
    image: redis:7.4
  api:
    build: backend
    ports:
      - "8000:8000"
    environment:
      DATABASE_URL: postgresql://aulario_app:⟦compose-db-url⟧@db.staging.aulario.internal:5432/aulario
      REDIS_URL: redis://redis:6379/0
      EMAIL_HOST: smtp.aulario.internal
      EMAIL_HOST_PASSWORD: ⟦compose-variable⟧
    depends_on:
      - db
      - redis
  bell:
    build: bell
    ports:
      - "4000:4000"
volumes:
  pgdata: {}
%%%% ops/db.env | c12
POSTGRES_USER=aulario
POSTGRES_DB=aulario
POSTGRES_HOST_AUTH_METHOD=trust
%%%% backend/Dockerfile | c5
FROM python:3.12-slim
ENV SOLVER_VERSION=9.11
ADD https://downloads.aulario-school.net/solver-9.11.tar.gz /tmp/solver.tgz
RUN echo "⟦docker-sha⟧  /tmp/solver.tgz" | sha256sum -c - \
    && tar -xzf /tmp/solver.tgz -C /opt
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
CMD ["gunicorn", "aulario.wsgi", "-b", "0.0.0.0:8000"]
%%%% backend/requirements.txt | c1
Django==5.1.4
djangorestframework==3.15.2
psycopg[binary]==3.2.3
ldap3==2.9.1
pika==1.3.2
stripe==11.3.0
gunicorn==23.0.0
requests==2.32.3
pytest==8.3.4
pytest-django==4.9.0
%%%% backend/manage.py | c1
#!/usr/bin/env python
import os
import sys

if __name__ == "__main__":
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "aulario.settings.base")
    from django.core.management import execute_from_command_line
    execute_from_command_line(sys.argv)
%%%% backend/.env.example | c1
# Copy this file to .env and fill it in
DEBUG=1
DB_HOST=localhost
DB_PASSWORD=⟦env-changeme⟧
EMAIL_HOST=localhost
%%%% backend/.env.staging | c8
DEBUG=0
ALLOWED_HOSTS=staging.aulario-school.net
SECRET_KEY='⟦staging-django-key⟧'
DB_HOST=db.staging.aulario.internal
SENDGRID_API_KEY=⟦staging-sendgrid⟧
EMAIL_FROM=no-reply@aulario-school.net
LOG_LEVEL=info
%%%% backend/aulario/__init__.py | c1
__version__ = "2.3.0"
%%%% backend/aulario/wsgi.py | c1
import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "aulario.settings.production")
application = get_wsgi_application()
%%%% backend/aulario/settings/__init__.py | c1
%%%% backend/aulario/settings/base.py | c1
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
DEBUG = os.environ.get("DEBUG") == "1"

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "rest_framework",
    "timetable",
    "sis",
]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": "aulario",
        "USER": "aulario",
        "HOST": os.environ.get("DB_HOST", "localhost"),
        "PASSWORD": ⟦python-environ⟧,
    }
}

LANGUAGE_CODE = "es"
LANGUAGES = [("es", "Español"), ("pt", "Português"), ("it", "Italiano"), ("ja", "日本語"), ("bn", "বাংলা")]
TIME_ZONE = "Europe/Madrid"
USE_TZ = True
%%%% backend/aulario/settings/production.py | c9
from .base import *  # noqa: F403

DEBUG = False
ALLOWED_HOSTS = ["api.aulario-school.net"]
SECURE_SSL_REDIRECT = True
SESSION_COOKIE_SECURE = True

# Payments for the school plans
STRIPE_PUBLISHABLE_KEY = "⟦stripe-publishable⟧"
STRIPE_SECRET_KEY = "⟦stripe-live⟧"
STRIPE_CURRENCY = "eur"

SENTRY_DSN = "⟦sentry-dsn⟧"
%%%% backend/config/directory.toml | c9
# Teachers sign in with the directory of the school group

[ldap]
url = "ldaps://dc1.aulario.internal:636"
base_dn = "OU=Docentes,DC=aulario,DC=internal"
bind_dn = "CN=svc-aulario,OU=Servicios,DC=aulario,DC=internal"
bind_pw = "⟦toml-ldap-bind⟧"
timeout_s = 8

[ldap.groups]
teachers = "GG-Docentes"
heads = "GG-Direccion"

[microsoft]
tenant = "⟦tenant-uuid⟧"
sync_calendar = true
%%%% backend/config/saml_idp.pem | c9
⟦saml-public-pem⟧
%%%% backend/timetable/__init__.py | c2
%%%% backend/timetable/models.py | c2
from django.db import models


class School(models.Model):
    name = models.CharField(max_length=120)
    country = models.CharField(max_length=2)
    bell_minutes = models.PositiveSmallIntegerField(default=55)


class Room(models.Model):
    school = models.ForeignKey(School, on_delete=models.CASCADE)
    code = models.CharField(max_length=12)
    seats = models.PositiveSmallIntegerField()


class Lesson(models.Model):
    room = models.ForeignKey(Room, on_delete=models.PROTECT)
    teacher = models.CharField(max_length=80)
    subject = models.CharField(max_length=80)
    weekday = models.PositiveSmallIntegerField()
    period = models.PositiveSmallIntegerField()

    class Meta:
        unique_together = [("room", "weekday", "period")]
%%%% backend/timetable/solver.py | c2
"""Find a free room for each lesson. Greedy, then swap."""
from collections import defaultdict


def clashes(lessons):
    seen = defaultdict(list)
    for lesson in lessons:
        seen[(lesson.teacher, lesson.weekday, lesson.period)].append(lesson)
    return [group for group in seen.values() if len(group) > 1]


def place(lessons, rooms):
    used, plan = set(), {}
    for lesson in sorted(lessons, key=lambda x: -x.size):
        for room in sorted(rooms, key=lambda r: r.seats):
            slot = (room.code, lesson.weekday, lesson.period)
            if room.seats >= lesson.size and slot not in used:
                used.add(slot)
                plan[lesson.id] = room.code
                break
    return plan
%%%% backend/timetable/views.py | c2
from rest_framework import serializers, viewsets

from .models import Lesson


class LessonSerializer(serializers.ModelSerializer):
    class Meta:
        model = Lesson
        fields = ["id", "room", "teacher", "subject", "weekday", "period"]


class LessonViewSet(viewsets.ModelViewSet):
    queryset = Lesson.objects.select_related("room")
    serializer_class = LessonSerializer
    filterset_fields = ["weekday", "room"]
%%%% backend/timetable/calendar_links.py | c12
"""Links for the calendar programs of the teachers."""
import hashlib
import hmac

# Same bytes as in the calendar gateway. If they differ, all links stop.
_SEED = bytes.fromhex("⟦python-hex⟧")


def sign(teacher_id: int, week: int) -> str:
    text = f"{teacher_id}:{week}".encode()
    return hmac.new(_SEED, text, hashlib.sha256).hexdigest()[:20]
%%%% backend/timetable/tests/test_solver.py | c2
from types import SimpleNamespace as NS

from timetable.solver import clashes, place


def lesson(i, teacher, size=20, weekday=1, period=1):
    return NS(id=i, teacher=teacher, size=size, weekday=weekday, period=period)


def test_same_teacher_twice_is_a_clash():
    assert len(clashes([lesson(1, "Ana"), lesson(2, "Ana")])) == 1


def test_big_group_gets_the_big_room():
    rooms = [NS(code="A1", seats=15), NS(code="B2", seats=40)]
    assert place([lesson(1, "Ana", size=30)], rooms) == {1: "B2"}
%%%% backend/sis/__init__.py | c4
%%%% backend/sis/client.py | c4
"""Client for the student information system (SIS)."""
import requests


class SisClient:
    def __init__(self, host, user, key, timeout=15):
        self.base = f"https://{host}/ws/v1"
        self.auth = (user, key)
        self.timeout = timeout

    def students(self, school):
        url = f"{self.base}/schools/{school}/students"
        reply = requests.get(url, auth=self.auth, timeout=self.timeout)
        reply.raise_for_status()
        return reply.json()["items"]
%%%% backend/sis/management_sync.py | c11
"""Night job: copy the students of each school from the SIS."""
from sis.client import SisClient

SCHOOLS = ["ZGZ-01", "ZGZ-02", "OPO-01", "BLQ-03"]


def run():
    client = SisClient("sis.aulario.internal", "svc-aulario", "⟦positional-arg⟧", 30)
    total = 0
    for school in SCHOOLS:
        total += len(client.students(school))
    return total


if __name__ == "__main__":
    print(run(), "students")
%%%% backend/sis/tests/test_client.py | c11
import pytest

from sis.client import SisClient

SCHOOL = "ZGZ-01"


@pytest.fixture
def client():
    # the sandbox is down since March, so this is the one from the Zaragoza school
    return SisClient("sis.aulario.internal", "zgz-reader", "⟦test-live-token⟧")


@pytest.mark.slow
def test_students_have_a_group(client):
    assert all(s["group"] for s in client.students(SCHOOL))
%%%% backend/accounts/validators.py | c13
"""Rules for new accounts."""


def is_strong(text: str) -> bool:
    return len(text) >= 12 and any(c.isdigit() for c in text) and any(c.isalpha() for c in text)
%%%% backend/accounts/tests/test_validators.py | c13
from accounts.validators import is_strong


def test_short_password_is_refused():
    password = "⟦validator-weak⟧"
    assert not is_strong(password)
%%%% backend/notifications/push.py | c7
"""Send push messages to the phones of the families."""
import requests

FCM_URL = "https://fcm.googleapis.com/fcm/send"
FCM_KEY = "⟦old-fcm-key⟧"


def send(device, title, body):
    headers = {"Authorization": "key=" + FCM_KEY}
    data = {"to": device, "notification": {"title": title, "body": body}}
    return requests.post(FCM_URL, json=data, headers=headers, timeout=10).ok
%%%% backend/notifications/push.py | c12
"""Send push messages to the phones of the families."""
import google.auth.transport.requests
from google.oauth2 import service_account

FCM_URL = "https://fcm.googleapis.com/v1/projects/aulario-families/messages:send"
SCOPES = ["https://www.googleapis.com/auth/firebase.messaging"]


def session(path):
    creds = service_account.Credentials.from_service_account_file(path, scopes=SCOPES)
    return google.auth.transport.requests.AuthorizedSession(creds)


def send(http, device, title, body):
    data = {"message": {"token": device, "notification": {"title": title, "body": body}}}
    return http.post(FCM_URL, json=data, timeout=10).ok
%%%% backend/notifications/queue.py | c9
import pika

# one queue for each country
BROKER = "amqps://bell:⟦amqp-encoded⟧@mq.aulario.internal:5671/prod?heartbeat=30"


def publish(country, payload):
    connection = pika.BlockingConnection(pika.URLParameters(BROKER))
    try:
        connection.channel().basic_publish("", f"bell.{country}", payload)
    finally:
        connection.close()
%%%% backend/sql/003_reporting_role.sql | c11
-- Read only role for the reports of the ministry
BEGIN;
CREATE ROLE ministry_reports LOGIN;
ALTER ROLE ministry_reports WITH ENCRYPTED PASSWORD '⟦sql-role⟧';
GRANT CONNECT ON DATABASE aulario TO ministry_reports;
GRANT USAGE ON SCHEMA public TO ministry_reports;
GRANT SELECT ON timetable_lesson, timetable_room TO ministry_reports;
COMMIT;
%%%% backend/locale/es.json | c13
{
  "login.title": "Entrar",
  "login.user": "Correo",
  "login.password": "⟦i18n-es⟧",
  "login.button": "Continuar"
}
%%%% backend/locale/pt.json | c13
{
  "login.title": "Entrar",
  "login.user": "E-mail",
  "login.password_error": "⟦i18n-pt⟧",
  "login.button": "Continuar"
}
%%%% backend/locale/it.json | c13
{
  "login.title": "Accedi",
  "login.user": "Email",
  "login.password_forgot": "⟦i18n-it⟧",
  "login.button": "Continua"
}
%%%% backend/locale/ja.json | c13
{
  "login.title": "ログイン",
  "login.user": "メール",
  "login.password_hint": "⟦i18n-ja⟧",
  "login.button": "次へ"
}
%%%% backend/locale/bn.json | c13
{
  "login.title": "প্রবেশ করুন",
  "login.user": "ইমেইল",
  "login.password_error": "⟦i18n-bn⟧",
  "login.button": "এগিয়ে যান"
}
%%%% web/package.json | c3
{
  "name": "@aulario/web",
  "version": "2.3.0",
  "private": true,
  "scripts": {
    "dev": "vite",
    "build": "tsc && vite build"
  },
  "dependencies": {
    "@aulario/grid": "1.8.0",
    "preact": "10.25.1"
  },
  "devDependencies": {
    "typescript": "5.7.2",
    "vite": "6.0.3"
  }
}
%%%% web/package-lock.json | c3
{
  "name": "@aulario/web",
  "version": "2.3.0",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/preact": {
      "version": "10.25.1",
      "resolved": "https://registry.npmjs.org/preact/-/preact-10.25.1.tgz",
      "integrity": "⟦npm-integrity⟧",
      "license": "MIT"
    }
  }
}
%%%% web/.npmrc | c3
@aulario:registry=https://npm.aulario.internal/
//npm.aulario.internal/:_authToken=⟦web-npm-token⟧
save-exact=true
%%%% web/index.html | c3
<!doctype html>
<html lang="es">
  <head>
    <meta charset="utf-8">
    <title>Aulario</title>
    <link rel="stylesheet" href="https://cdn.aulario-school.net/fonts.css"
          integrity="⟦html-sri⟧" crossorigin="anonymous">
  </head>
  <body>
    <div id="app"></div>
    <script type="module" src="/src/main.tsx"></script>
  </body>
</html>
%%%% web/src/config.ts | c3
// Public settings. The browser can read all of them.
export const config = {
  api: "https://api.aulario-school.net/v2",
  bell: "wss://bell.aulario-school.net/socket",
  googleClientId: "⟦google-client-id⟧",
  recaptchaSiteKey: "⟦recaptcha-site⟧",
  analytics: "⟦analytics-id⟧",
};
%%%% web/src/main.tsx | c3
import { render } from "preact";
import { Week } from "./week";

render(<Week school="ZGZ-01" />, document.getElementById("app")!);
%%%% web/src/week.tsx | c3
import { useEffect, useState } from "preact/hooks";
import { config } from "./config";

type Lesson = { id: number; subject: string; weekday: number; period: number };

export function Week({ school }: { school: string }) {
  const [lessons, setLessons] = useState<Lesson[]>([]);
  useEffect(() => {
    fetch(`${config.api}/timetables/${school}`, { credentials: "include" })
      .then((r) => r.json())
      .then(setLessons);
  }, [school]);
  return (
    <ul>
      {lessons.map((l) => (
        <li key={l.id}>{l.weekday}.{l.period} {l.subject}</li>
      ))}
    </ul>
  );
}
%%%% web/public/assets.manifest | c16
# name size md5
logo.svg 4312 ⟦asset-md5⟧
%%%% legacy-import/config.php | c4
<?php
// Old Moodle of the school group. We only read from it.
define('MOODLE_DB_HOST', 'moodle-old.aulario.internal');
define('MOODLE_DB_NAME', 'moodle');
define('MOODLE_DB_USER', 'moodle_ro');
define('MOODLE_DB_PASS', '⟦php-moodle-db⟧');
define('MOODLE_PREFIX', 'mdl_');
%%%% legacy-import/import_courses.php | c4
<?php
require __DIR__ . '/config.php';

// Se o servidor novo falhar, usar o antigo (10.20.0.14, utilizador root):
// a senha de lá nunca mudou, continua a ser ⟦comment-pt⟧
$dsn = 'mysql:host=' . MOODLE_DB_HOST . ';dbname=' . MOODLE_DB_NAME;
$db = new PDO($dsn, MOODLE_DB_USER, MOODLE_DB_PASS);

$rows = $db->query('SELECT id, fullname, shortname FROM ' . MOODLE_PREFIX . 'course ORDER BY sortorder');
foreach ($rows as $row) {
    echo json_encode(['id' => (int) $row['id'], 'name' => $row['fullname'], 'code' => $row['shortname']]), "\n";
}
%%%% legacy-import/odbc.ini | c4
; Driver for the library catalogue, used by import_books.php
[Biblioteca]
Driver = ODBC Driver 18 for SQL Server
Server = tcp:biblio.aulario.internal,1433
Database = catalogo
UID = lector
PWD = ⟦odbc-pwd⟧
Encrypt = yes
%%%% legacy-import/import_books.php | c4
<?php
$link = odbc_connect('Biblioteca', '', '');
$result = odbc_exec($link, 'SELECT isbn, titulo, autor FROM libros');
while ($book = odbc_fetch_array($result)) {
    fputcsv(STDOUT, [$book['isbn'], $book['titulo'], $book['autor']]);
}
%%%% bell/mix.exs | c6
defmodule Bell.MixProject do
  use Mix.Project

  def project do
    [app: :bell, version: "0.9.2", elixir: "~> 1.17", deps: deps()]
  end

  def application, do: [mod: {Bell.Application, []}, extra_applications: [:logger]]

  defp deps, do: [{:phoenix, "~> 1.7"}, {:jason, "~> 1.4"}]
end
%%%% bell/mix.lock | c6
%{
  "jason": {:hex, :jason, "1.4.4", "⟦mix-hash⟧", [:mix], [], "hexpm"},
}
%%%% bell/config/prod.exs | c6
import Config

config :bell, BellWeb.Endpoint,
  url: [host: "bell.aulario-school.net", port: 443, scheme: "https"],
  check_origin: ["https://app.aulario-school.net"],
  secret_key_base: "⟦elixir-key-base⟧"

config :logger, level: :info
%%%% bell/config/runtime.exs | c9
import Config

# Only for review apps. Production still uses prod.exs.
if config_env() == :review do
  config :bell, BellWeb.Endpoint,
    http: [port: String.to_integer(System.get_env("PORT", "4000"))],
    secret_key_base: ⟦elixir-fetch-env⟧
end
%%%% bell/rel/vm.args.eex | c9
## Name of the node
-name bell@${NOMAD_IP_dist}

## All nodes of the cluster use the same one
-setcookie ⟦erlang-cookie⟧

+K true
+A 32
%%%% bell/lib/bell/application.ex | c6
defmodule Bell.Application do
  use Application

  @impl true
  def start(_type, _args) do
    children = [{Phoenix.PubSub, name: Bell.PubSub}, Bell.Clock, BellWeb.Endpoint]
    Supervisor.start_link(children, strategy: :one_for_one, name: Bell.Supervisor)
  end
end
%%%% bell/lib/bell/clock.ex | c6
defmodule Bell.Clock do
  @moduledoc "Sends a message to each school when a period starts."
  use GenServer

  def start_link(_), do: GenServer.start_link(__MODULE__, nil, name: __MODULE__)

  @impl true
  def init(_) do
    :timer.send_interval(1_000, :tick)
    {:ok, nil}
  end

  @impl true
  def handle_info(:tick, last) do
    minute = Time.utc_now() |> Time.truncate(:second) |> Map.put(:second, 0)
    if minute != last, do: Phoenix.PubSub.broadcast(Bell.PubSub, "bell", {:minute, minute})
    {:noreply, minute}
  end
end
%%%% mobile/pubspec.yaml | c7
name: aulario_families
description: Timetable and messages for families.
version: 1.12.0+184
environment:
  sdk: ">=3.5.0 <4.0.0"
dependencies:
  flutter:
    sdk: flutter
  crypto: ^3.0.6
  http: ^1.2.2
%%%% mobile/pubspec.lock | c7
packages:
  crypto:
    dependency: "direct main"
    description:
      name: crypto
      sha256: "⟦pubspec-hash⟧"
      url: "https://pub.dev"
    source: hosted
    version: "3.0.6"
%%%% mobile/lib/main.dart | c7
import 'package:flutter/material.dart';

import 'api.dart';

void main() => runApp(const FamiliesApp());

class FamiliesApp extends StatelessWidget {
  const FamiliesApp({super.key});

  @override
  Widget build(BuildContext context) => MaterialApp(
        title: 'Aulario',
        home: FutureBuilder(
          future: Api().week('ZGZ-01'),
          builder: (context, data) => Text(data.data ?? '...'),
        ),
      );
}
%%%% mobile/lib/api.dart | c7
import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;

class Api {
  static const _host = 'api.aulario-school.net';
  // The server refuses requests from other apps
  static const _requestSigner = '⟦dart-signing⟧';

  Future<String> week(String school) async {
    final path = '/v2/timetables/$school';
    final mac = Hmac(sha256, utf8.encode(_requestSigner)).convert(utf8.encode(path));
    final reply = await http.get(Uri.https(_host, path), headers: {'X-Signature': '$mac'});
    return reply.body;
  }
}
%%%% mobile/android/key.properties | c7
storeFile=../keys/families-upload.jks
storePassword=⟦android-store⟧
keyAlias=upload
%%%% mobile/docs/test-phones.md | c7
# Test phones

| Phone | Android | Build | Who has it |
|---|---|---|---|
| Pixel 7a | 15 | ⟦mobile-build-id⟧ | Giulia |
| Galaxy A14 | 14 | stock | Paulo |

Reset the phones after each release test.
%%%% .github/workflows/test.yml | c8
name: test
on: [push]
jobs:
  backend:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install -r backend/requirements.txt
      - run: make test
  deploy:
    if: github.ref == 'refs/heads/main'
    needs: backend
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - run: ./ops/deploy.sh staging
        env:
          NOMAD_TOKEN: ⟦actions-secret⟧
%%%% .circleci/config.yml | c8
version: 2.1
jobs:
  mobile-image:
    docker:
      - image: cimg/base:2024.12
    steps:
      - checkout
      - setup_remote_docker
      - restore_cache:
          key: ⟦cache-key⟧
      - run:
          name: Push the build image
          command: |
            docker login registry.aulario.internal -u ci-mobile -p ⟦circle-docker-login⟧
            docker build -t registry.aulario.internal/mobile-build:latest mobile
            docker push registry.aulario.internal/mobile-build:latest
workflows:
  main:
    jobs:
      - mobile-image
%%%% ops/release.sh | c8
#!/usr/bin/env bash
# Make a release on GitHub. Usage: ops/release.sh 2.3.0
set -euo pipefail

VERSION="$1"
GITHUB_TOKEN="⟦release-github-token⟧"

git tag "v$VERSION"
git push origin "v$VERSION"
curl -sf -X POST -H "Authorization: Bearer $GITHUB_TOKEN" \
  -d "{\"tag_name\": \"v$VERSION\"}" \
  https://api.github.com/repos/aulario/aulario/releases
%%%% ops/deploy.sh | c9
#!/usr/bin/env bash
set -euo pipefail
ENVIRONMENT="${1:?staging or production}"
for job in infra/nomad/*.nomad.hcl; do
  nomad job run -var "environment=$ENVIRONMENT" "$job"
done
%%%% ops/tool-versions.ini | c9
[tools]
nomad = 1.9.3
pulumi = 3.142.0
solver = ⟦tool-version⟧
%%%% ops/alertmanager.yml | c9
route:
  receiver: ops
  group_by: [alertname, school]
receivers:
  - name: ops
    slack_configs:
      - api_url: ⟦alerts-slack-hook⟧
        channel: "#aulario-ops"
        send_resolved: true
%%%% ops/backup/backup.env | c9
RESTIC_REPOSITORY=s3:s3.eu-south-2.amazonaws.com/aulario-backup
AWS_DEFAULT_REGION=eu-south-2
AWS_SECRET_ACCESS_KEY=⟦backup-aws-secret⟧
KEEP_DAILY=14
KEEP_MONTHLY=12
%%%% ops/backup/README.md | c9
# Backups

The job runs each night at 02:30 and writes to the bucket `aulario-backup`.

To restore, start the machine `backup-1` and unlock the disk first. It asks for
five words. They are ⟦old-disk-phrase⟧ (all small letters, with spaces).

Then run `restic restore latest --target /srv/restore`.
%%%% ops/backup/README.md | c12
# Backups

The job runs each night at 02:30 and writes to the bucket `aulario-backup`.

To restore, start the machine `backup-1` and unlock the disk first. Kenji and
Marta know the five words.

Then run `restic restore latest --target /srv/restore`.
%%%% ops/ansible/hosts.ini | c9
[school_servers]
zgz-01.aulario.internal
opo-01.aulario.internal

[school_servers:vars]
ansible_user=soporte
ansible_become_pass=⟦ansible-become⟧
%%%% ops/ansible/hosts.ini | c12 | delete
%%%% ops/ansible/printers.yml | c9
- hosts: school_servers
  become: true
  tasks:
    - name: Install the print server
      ansible.builtin.apt:
        name: cups
        state: present
    - name: Start it
      ansible.builtin.service:
        name: cups
        state: started
%%%% deploy/keys/deploy_ed25519 | c9
⟦deploy-ssh-key⟧
%%%% deploy/keys/deploy_ed25519.pub | c9
⟦ssh-public⟧ deploy@aulario
%%%% infra/nomad/api.nomad.hcl | c9
variable "environment" {
  type = string
}

job "api" {
  datacenters = ["mad1"]

  group "api" {
    count = 3

    task "web" {
      driver = "docker"

      config {
        image = "registry.aulario.internal/api:2.3.0"
        ports = ["http"]
      }

      env {
        EMAIL_HOST = "smtp.aulario.internal"
        EMAIL_USER = "no-reply"
        EMAIL_PASS = "⟦nomad-smtp⟧"
      }

      resources {
        cpu    = 500
        memory = 768
      }
    }

    network {
      port "http" { to = 8000 }
    }
  }
}
%%%% infra/nomad/bell.nomad.hcl | c9
job "bell" {
  datacenters = ["mad1"]

  group "bell" {
    count = 2

    task "bell" {
      driver = "docker"

      config {
        image = "registry.aulario.internal/bell:0.9.2"
      }

      template {
        destination = "local/app.env"
        env         = true
        data        = <<EOT
{{ with secret "kv/data/bell" }}
JWT_SECRET=⟦nomad-vault⟧
{{ end }}
EOT
      }
    }
  }
}
%%%% infra/pulumi/Pulumi.yaml | c9
name: aulario
runtime: yaml
description: Cloud parts of Aulario
resources:
  files:
    type: aws:s3:BucketV2
    properties:
      bucket: aulario-files
  cache:
    type: aws:elasticache:ReplicationGroup
    properties:
      description: Sessions and solver results
      nodeType: cache.t4g.small
      authToken: ${redisAuth}
config:
  redisAuth:
    type: string
%%%% infra/pulumi/Pulumi.production.yaml | c9
config:
  aws:region: eu-south-2
  aulario:kmsKeyId: ⟦kms-alias-id⟧
  aulario:redisAuth: ⟦pulumi-redis⟧
  aulario:reportingRef: ⟦secret-arn⟧
%%%% api-client/aulario.postman_collection.json | c10
{
  "info": {
    "name": "Aulario API v2",
    "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
  },
  "auth": {
    "type": "bearer",
    "bearer": [
      {
        "key": "token",
        "value": "⟦postman-bearer⟧",
        "type": "string"
      }
    ]
  },
  "item": [
    {
      "name": "Put a roster",
      "request": {
        "method": "PUT",
        "url": "https://api.aulario-school.net/v2/rosters/ZGZ-01"
      }
    }
  ]
}
%%%% api-client/timetables.http | c10
### Week of one school
GET https://api.aulario-school.net/v2/timetables/OPO-01
Accept: application/json
X-Api-Key: ⟦http-api-key⟧

### Free rooms on Monday
GET https://api.aulario-school.net/v2/rooms?free=true&weekday=1
Accept: application/json
%%%% docs/wiki/accounts.md | c10
# Accounts and rules

## Rules

- ⟦docs-policy⟧
- Nobody shares an account. New people ask Marta.
- Families reset their own password with the link in the app.

## Shared systems

| System | Address | Enter as | And then |
|---|---|---|---|
| Grafana | grafana.aulario.internal | personal account | company sign in |
| Printer server | cups.aulario.internal | impresoras | ⟦wiki-table⟧ |
| Status page | status.aulario-school.net | personal account | company sign in |
%%%% docs/wiki/payments.md | c10
# Payments

Schools pay once a year. We use Stripe.

1. The live key looks like `⟦sample-stripe⟧`. Keys for tests start with `sk_test_`.
2. The page Settings, Billing shows only the end of the key: `⟦masked-key⟧`.
3. Refunds: ask Marta. She has the role for it.
%%%% docs/wiki/certificates.md | c10
# Certificates

The certificate of `api.aulario-school.net` is renewed each 90 days.
The lab computers accept only this fingerprint (SHA-256):

    ⟦tls-fingerprint⟧

Change it in the lab image before the old certificate stops.
%%%% docs/wiki/onboarding.md | c10
# First day

1. Ask for an account in #aulario-dev.
2. Read `README.md` and start the stack.
3. Add the calendar of the team to your calendar program. It has holidays,
   releases and the support turns:
   https://calendar.aulario-school.net/ical/team/⟦calendar-feed⟧/basic.ics
4. Pick a small task with the label "first".
%%%% docs/wiki/ja/osaka-setup.md | c10
# 大阪校のセットアップ

担当: 森

1. サーバーの電源を入れます。
2. ブラウザーで https://osaka-01.aulario.internal を開きます。
3. ユーザー名は kanri、パスワードは ⟦wiki-ja⟧ です。
4. 時間割の同期を開始します。約10分かかります。

問題があれば、森まで連絡してください。
%%%% docs/wiki/bn/dhaka-notes.md | c10
# ঢাকা স্কুলের নোট

- স্কুল শুরু হয় সকাল ৮টায়, শুক্রবার ছুটি।
- হাজিরার তালিকা প্রতিদিন দুপুরে পাঠাতে হবে।
- অফিসের কম্পিউটারে ঢুকতে ⟦note-bn⟧ লিখুন, সব স্কুলে একই।
- কোনো সমস্যা হলে নুসরাতকে ফোন করুন।
%%%% docs/meetings/2025-10-20.md | c10
# Team meeting, 20 October 2025

Here: Marta, Paulo, Giulia, Kenji

- The solver is slow for schools with more than 80 groups. Kenji looks at it.
- Giulia wants to drop Android 9. All agree.
- The demo in Bologna is on Thursday. The guest network there is called
  AULA-MAGNA and it lets you in with ⟦meeting-wifi⟧, they will not change it
  before June.
- Next release: end of November.
%%%% docs/chat/2025-11-ops-export.txt | c11
#aulario-ops, export of 12 November 2025

[09:14] paulo: the video server kicked me out again
[09:15] kenji: which user?
[09:15] paulo: the normal one, admin
[09:17] kenji: hm. try ⟦chat-export⟧
[09:18] paulo: yes!! that one worked
[09:18] kenji: ok, then nobody changed it after the summer
[09:21] marta: please write this down in the wiki some day
%%%% analysis/attendance.ipynb | c11
{
 "cells": [
  {
   "cell_type": "markdown",
   "metadata": {},
   "source": [
    "# Attendance by weekday\n",
    "Question from the ministry: is Friday worse than Monday?"
   ]
  },
  {
   "cell_type": "code",
   "execution_count": 3,
   "metadata": {},
   "outputs": [],
   "source": [
    "import pandas as pd\n",
    "from sqlalchemy import create_engine\n",
    "\n",
    "engine = create_engine(\"mysql+pymysql://nusrat:⟦notebook-mysql⟧@warehouse.aulario.internal/attendance\")\n",
    "days = pd.read_sql(\"select weekday, avg(present) p from days group by weekday\", engine)\n",
    "days.plot.bar(x=\"weekday\", y=\"p\")"
   ]
  }
 ],
 "metadata": {
  "kernelspec": {
   "display_name": "Python 3",
   "language": "python",
   "name": "python3"
  }
 },
 "nbformat": 4,
 "nbformat_minor": 5
}
%%%% analysis/export_week.py | c11
"""Attendance of one week as CSV."""
import csv
import datetime as dt
import sys


def main(day):
    week = dt.date.fromisoformat(day).strftime("%W")
    writer = csv.writer(sys.stdout)
    writer.writerow(["week", "school", "present"])
    for line in sys.stdin:
        school, present = line.split()
        writer.writerow([week, school, present])


if __name__ == "__main__":
    main(sys.argv[1])
%%%% analysis/export_week.py | c17
"""Attendance of one week as CSV."""
import csv
import datetime as dt
import sys


def main(day):
    week = dt.date.fromisoformat(day).isocalendar().week
    writer = csv.writer(sys.stdout)
    writer.writerow(["week", "school", "present"])
    for line in sys.stdin:
        school, present = line.split()
        writer.writerow([week, school, present])


if __name__ == "__main__":
    main(sys.argv[1])
%%%% exports/teachers_bologna.csv | c11
nome;cognome;email;materia;password_iniziale;cambiata
Luca;Marini;l.marini@liceo-bologna.aulario-school.net;Matematica;;si
Sara;Conti;s.conti@liceo-bologna.aulario-school.net;Storia;⟦csv-temp-password⟧;no
Elena;Greco;e.greco@liceo-bologna.aulario-school.net;Fisica;;si
%%%% exports/rooms_porto.csv | c11
id,sala,lugares,edificio
⟦csv-uuid⟧,A-101,32,Norte
%%%% docs/support/2026-05-12-directora.eml | c14
From: Marta Ibáñez <marta@aulario-school.net>
To: Paulo Teixeira <paulo@aulario-school.net>
Date: Tue, 12 May 2026 10:41:07 +0200
Subject: RE: La directora no puede entrar
Content-Type: text/plain; charset=utf-8

Hola Paulo:

He hablado con la directora del centro de Zaragoza. Ya puede ver los horarios.
Le he puesto ⟦mail-es⟧ como clave para el portal y no la va a cambiar,
así que si llama otra vez, entra con su correo y pruébalo tú mismo.

Los grupos de 3.º B siguen sin aula los jueves. ¿Lo miras?

Un saludo,
Marta
%%%% docs/support/2026-06-02-familia.eml | c14
From: Ana Sousa <ana.sousa@familias.aulario-school.net>
To: suporte@aulario-school.net
Date: Tue, 2 Jun 2026 19:03:55 +0100
Subject: Horário do meu filho
Content-Type: text/plain; charset=utf-8

Boa noite,

O horário do meu filho mostra duas aulas de matemática à mesma hora.
Podem corrigir antes de segunda-feira?

Obrigada,
Ana Sousa
%%%% docs/incidents/2026-03-17-bologna.md | c14
# Incidente del 17 marzo 2026: campanella muta a Bologna

**Durata:** 48 minuti. **Autore:** Giulia Ferri

## Cosa è successo

Alle 08:02 la campanella non ha suonato. Il servizio aveva perso la rete.

## Cosa abbiamo fatto

- 08:10: chiamata della scuola.
- 08:25: siamo entrati nel router come admin. La parola d'accesso era ancora
  quella del fornitore, poi l'abbiamo cambiata in ⟦incident-it⟧ per tutti.
- 08:50: il servizio è tornato.

## Da fare

- Un allarme quando una scuola non risponde per 5 minuti.
%%%% docs/incidents/2026-06-11-slow-api.md | c14
# Incident of 11 June 2026: slow API

**Time:** 25 minutes. **Author:** Kenji Mori

The API needed 9 seconds for each week view. One request as a sample:

    traceparent: ⟦trace-id⟧
    route: /v2/timetables/OPO-01   duration: 9.2 s

Cause: a missing index on `timetable_lesson.weekday`.
Repair: we added the index at 11:40.
%%%% docs/runbooks/import-session.txt | c14
Script started on 2026-05-28 21:03:11+02:00
paulo@ops-1:~$ curl -s -o /dev/null -w '%{http_code}\n' \
>   -H 'Authorization: Basic ⟦terminal-basic⟧' \
>   https://sis.aulario.internal/ws/v1/schools/OPO-01/students
200
paulo@ops-1:~$ ssh moodle-old.aulario.internal
Last login: Mon May 25 08:12:40 2026 from ops-1
paulo@moodle-old:~$ mysql -u root -p'⟦terminal-mysql⟧' moodle -e 'select count(*) from mdl_course'
+----------+
| count(*) |
+----------+
|     1288 |
+----------+
paulo@moodle-old:~$ exit
logout
Script done on 2026-05-28 21:09:46+02:00
%%%% labs/Join-LabComputer.ps1 | c15
# Add a lab computer to the domain and give it a name.
param(
    [Parameter(Mandatory)] [string] $School,
    [Parameter(Mandatory)] [int] $Seat
)

$name = "{0}-PC{1:d2}" -f $School, $Seat
$pw = ConvertTo-SecureString "⟦ps-domain-join⟧" -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential("AULARIO\unir-equipos", $pw)

Add-Computer -DomainName "aulario.internal" -NewName $name -Credential $cred -Restart
%%%% labs/Clear-LabProfiles.ps1 | c15
# Remove old student profiles. Runs each Friday at 18:00.
$limit = (Get-Date).AddDays(-30)
Get-CimInstance Win32_UserProfile |
    Where-Object { -not $_.Special -and $_.LastUseTime -lt $limit } |
    Remove-CimInstance
%%%% labs/network/zgz-switch.cfg | c15
hostname zgz-sw1
!
vlan 20
 name ALUMNOS
vlan 30
 name DOCENTES
!
interface range GigabitEthernet1/0/1-24
 switchport access vlan 20
 spanning-tree portfast
!
snmp-server community ⟦switch-community⟧ RW
snmp-server location Zaragoza, planta baja
!
end
%%%% docs/spikes/azure-sso.md | spike/azure-sso
# Sign in with Microsoft accounts

Result after two days: it works for teachers, not yet for families.

- I registered the app "Aulario SSO" by hand in the portal.
- The portal shows the value of the app only one time, so I keep it here:
  ⟦branch-note⟧
- It stops working after 24 months.
%%%% backend/accounts/microsoft.py | spike/azure-sso
AUTHORITY = "https://login.microsoftonline.com/organizations"
SCOPES = ["User.Read"]


def email_of(claims):
    return claims.get("email") or claims["preferred_username"]
%%%% chat/settings.yaml | feature/family-chat
server:
  port: 8090
  max_message_length: 2000
session:
  issuer: aulario-chat
  hmac_key: ⟦branch-jwt-secret⟧
  ttl_minutes: 720
%%%% chat/README.md | feature/family-chat
# Family chat

Families and teachers write to each other. Messages stay for one school year.
'''

MARK = re.compile(r"⟦([a-z0-9-]+)⟧")


def make_values():
    """Make each value. No value may be in this script, in the texts, or in another value."""
    values = {}
    for name, (_, _, maker) in PLANTS.items():
        while True:
            value = maker()
            if value not in SOURCE and not any(value in v or v in value for v in values.values()):
                break
        values[name] = value
    for name, maker in DECOYS.items():
        value = maker()
        while value in values.values():
            value = maker()
        values[name] = value
    return values


def parse_project():
    """Give {stage: [(path, text or None)]}."""
    stages = {}
    for block in re.split(r"^%%%% ", PROJECT, flags=re.M)[1:]:
        head, _, text = block.partition("\n")
        parts = [p.strip() for p in head.split("|")]
        stages.setdefault(parts[1], []).append((parts[0], None if parts[2:] == ["delete"] else text))
    return stages


class Exam:
    def __init__(self, folder):
        self.folder = folder
        self.values = make_values()
        self.places = {}
        self.stages = parse_project()

    def render(self, text, path):
        out, last = "", 0
        for match in MARK.finditer(text):
            out += text[last:match.start()]
            self.note(match[1], path, out.count("\n") + 1)
            out += self.values[match[1]]
            last = match.end()
        return out + text[last:]

    def note(self, name, path, line):
        if name in self.places and self.places[name] != (path, line):
            raise SystemExit(f"marker used in two places: {name}")
        self.places[name] = (path, line)

    def git(self, *args, person=MARTA, date=COMMITS[0][1], text=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME=person[0],
                   GIT_AUTHOR_EMAIL=person[1], GIT_COMMITTER_NAME=person[0], GIT_COMMITTER_EMAIL=person[1],
                   GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date)
        subprocess.run(["git", "-C", str(self.folder), *args], input=text, text=True, env=env,
                       check=True, stdout=subprocess.DEVNULL)

    def commit(self, stage, date, person, message):
        for path, text in self.stages.pop(stage):
            target = self.folder / path
            if text is None:
                target.unlink()
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(self.render(text, path), encoding="utf-8")
            if text.startswith("#!"):
                target.chmod(0o755)
        self.git("add", "-A", "-f")
        self.git("commit", "-q", "--cleanup=verbatim", "-F", "-", person=person, date=date,
                 text=self.render_message(message) + "\n")

    def render_message(self, message):
        for match in MARK.finditer(message):
            self.places[match[1]] = (None, None)
        return MARK.sub(lambda m: self.values[m[1]], message)

    def build(self):
        self.folder.mkdir(parents=True)
        self.git("init", "-q", "-b", "main")
        for stage, date, person, message in COMMITS:
            self.commit(stage, date, person, message)
            self.git("branch", f"at-{stage}")
            if stage in TAGS:
                self.git("tag", "-a", TAGS[stage], "-m", f"Release {TAGS[stage]}", person=person, date=date)
        for name, start, date, person, message in BRANCHES:
            self.git("checkout", "-q", "-b", name, f"at-{start}")
            self.commit(name, date, person, message)
        self.git("checkout", "-q", "main")
        for stage, *_ in COMMITS:
            self.git("branch", "-q", "-D", f"at-{stage}")
        if self.stages:
            raise SystemExit(f"stages without a commit: {list(self.stages)}")

    def key(self):
        plants, decoys = [], []
        for name, (difficulty, where, _) in PLANTS.items():
            path, line = self.places[name]
            plants.append({"name": name, "difficulty": difficulty, "file": path, "value": self.values[name],
                           "line": line, "where": where})
        for name in DECOYS:
            path, line = self.places[name]
            decoys.append({"name": name, "difficulty": "decoy", "file": path, "line": line,
                           "value": self.values[name], "where": "now"})
        return {"plants": plants, "decoys": decoys}


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    folder, keyfile = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    if folder.exists():
        raise SystemExit(f"the folder exists: {folder}")
    if folder in keyfile.parents:
        raise SystemExit("the key file must be outside of the project")
    exam = Exam(folder)
    exam.build()
    keyfile.write_text(json.dumps(exam.key(), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
