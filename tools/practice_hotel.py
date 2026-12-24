#!/usr/bin/env python3
"""Generate a small hotel booking project that contains FAKE secrets.

Usage: python3 make.py FOLDER KEYFILE

All values are random and made at run time. No value is printed.
KEYFILE is the answer key (JSON, mode 0600).
"""
import base64
import json
import os
import re
import secrets
import string
import subprocess
import sys
import zlib
from pathlib import Path

ALNUM = string.ascii_letters + string.digits
B62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
URLSAFE = ALNUM + "-_"

WORDS = ("harbour tulip mango lantern copper walnut orbit saffron pebble meadow falcon "
         "ginger velvet anchor maple comet thistle biscuit canyon marble otter juniper "
         "cobalt willow parcel ember lagoon turnip cricket magnet bramble cinnamon "
         "puffin rocket sandal teapot violin badger clover dragon").split()


# ---------------------------------------------------------------- values

def pick(alphabet, n):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def hexs(n):
    return secrets.token_hex(n // 2)


def b64(raw):
    return base64.b64encode(raw).decode()


def human(style):
    """A password as a person makes it: words and digits."""
    a, b = secrets.SystemRandom().sample(WORDS, 2)
    two = str(secrets.randbelow(90) + 10)
    year = str(2015 + secrets.randbelow(10))
    return {
        "plain": a + b + two,
        "camel": a.capitalize() + b.capitalize() + two,
        "bang": a.capitalize() + b + year + "!",
        "dash": a.capitalize() + "-" + b.capitalize() + "-" + two,
        "leet": a.capitalize().replace("o", "0").replace("e", "3") + b + "#" + two,
        "under": a + "_" + b + "_" + year,
    }[style]


def checksummed(prefix):
    """Token with 30 random characters and a base62 CRC32 tail."""
    body = pick(ALNUM, 30)
    n, tail = zlib.crc32(body.encode()), ""
    while n:
        n, r = divmod(n, 62)
        tail = B62[r] + tail
    return prefix + body + tail.rjust(6, "0")


def der(tag, body):
    n = len(body)
    if n < 128:
        size = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        size = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + size + body


def der_int(n):
    return der(2, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def odd(bits):
    return secrets.randbits(bits) | (1 << (bits - 1)) | 1


def rsa_private_der():
    """Correct structure, random numbers. It is not a working key."""
    nums = [0, odd(2048), 65537, odd(2046)] + [odd(1024) for _ in range(5)]
    return der(0x30, b"".join(der_int(n) for n in nums))


RSA_OID = der(0x30, bytes.fromhex("06092a864886f70d0101010500"))


def pem(label, raw):
    text = b64(raw)
    rows = [text[i:i + 64] for i in range(0, len(text), 64)]
    dash = "-" * 5
    return "\n".join([dash + "BEGIN " + label + dash] + rows + [dash + "END " + label + dash])


def make_values():
    private = "PRIVATE" + " KEY"
    pkcs8 = der(0x30, der_int(0) + RSA_OID + der(4, rsa_private_der()))
    public = der(0x30, RSA_OID + der(3, b"\0" + der(0x30, der_int(odd(2048)) + der_int(65537))))
    ssh_pub = b"\0\0\0\x0bssh-ed25519\0\0\0 " + secrets.token_bytes(32)
    u = hexs(32)
    v = {
        # easy
        "aws_access_key_id": "AK" + "IA" + pick(string.ascii_uppercase + "234567", 16),
        "aws_secret_access_key": pick(ALNUM + "/+", 40),
        "stripe_live_key": "sk" + "_live_" + "51" + pick(ALNUM, 97),
        "postgres_url_password": pick(ALNUM, 22),
        "github_pat": checksummed("gh" + "p_"),
        "slack_bot_token": "xo" + "xb-" + "-".join(
            [str(secrets.randbelow(9) + 1) + pick(string.digits, 11),
             str(secrets.randbelow(9) + 1) + pick(string.digits, 12), pick(ALNUM, 24)]),
        "sendgrid_key": "S" + "G." + pick(URLSAFE, 22) + "." + pick(URLSAFE, 43),
        "bastion_rsa_key": pem("RSA " + private, rsa_private_der()),
        "google_api_key": "AI" + "za" + "Sy" + pick(URLSAFE, 33),
        "slack_webhook": "https://hooks.slack" + ".com/services/T" + pick(
            string.ascii_uppercase + string.digits, 10) + "/B" + pick(
            string.ascii_uppercase + string.digits, 10) + "/" + pick(ALNUM, 24),
        "npm_token": checksummed("np" + "m_"),
        "anthropic_key": "sk-" + "ant-" + "api03-" + pick(URLSAFE, 93) + "AA",
        "gitlab_pat_history": "gl" + "pat-" + pick(ALNUM, 20),
        # medium
        "jwt_signing_secret": hexs(64),
        "smtp_password_ini": human("bang"),
        "k8s_db_password_b64": b64(human("dash").encode()),
        "compose_db_password": human("under"),
        "redis_url_password": pick(ALNUM, 18),
        "azure_storage_key": b64(secrets.token_bytes(64)),
        "twilio_auth_token": hexs(32),
        "keystore_password": human("camel"),
        "maven_repo_password": human("dash"),
        "telegram_bot_token": str(secrets.randbelow(9) + 1) + pick(string.digits, 9)
                              + ":" + "AA" + pick(URLSAFE, 33),
        "gcp_service_account_key": json.dumps(pem(private, pkcs8) + "\n")[1:-1],
        "env_production_db_password_history": human("bang"),
        "mailgun_key_branch": "ke" + "y-" + hexs(32),
        "datadog_key_message": hexs(32),
        # hard
        "onboarding_doc_password": human("plain"),
        "sftp_comment_password": human("leet"),
        "channel_key_split": pick(ALNUM, 24),
        "rates_basic_auth_atob": b64(("svc_rates:" + human("bang")).encode()),
        "debug_log_login_password": human("camel"),
        "sql_seed_password": human("bang"),
        "cassette_basic_auth": b64(("velmora-api:" + pick(ALNUM, 20)).encode()),
        "runbook_curl_password": human("dash"),
        "sshpass_password_history": human("leet"),
        "postman_header_key_history": hexs(40),
        "pms_login_tuple_history": human("under"),
        "door_lock_hex_branch": human("bang").encode().hex(),
        "staging_admin_password_message": human("camel"),
        # decoys
        "placeholder_stripe_key": "sk" + "_live_" + "x" * 24,
        "placeholder_db_password": "change-me-please",
        "npm_integrity": "sha512-" + b64(secrets.token_bytes(64)),
        "image_digest": "sha256:" + hexs(64),
        "tenant_uuid": "-".join([u[:8], u[8:12], "4" + u[13:16], "a" + u[17:20], u[20:]]),
        "ssh_public_key": "ssh-ed25519 " + b64(ssh_pub),
        "ci_secret_reference": "${{ secrets.DEPLOY_TOKEN }}",
        "terraform_variable_reference": "var.db_password",
        "aws_documentation_key": "AK" + "IA" + "IOSFODNN7" + "EXAMPLE",
        "stripe_test_card": "4242" * 4,
        "changelog_commit_hash": hexs(40),
        "download_checksum": hexs(64),
        "partner_public_key": pem("PUBLIC" + " KEY", public),
        "python_env_reference": 'os.environ["PMS_API_TOKEN"]',
        "recaptcha_test_site_key": "6LeIxAcTAAAA" + "AJcZVRqyHh71" + "UMIEGNQ_MXjiZKhI",
        # helpers: not secret, not in the answer key
        "r_rds": "booking-prod.c" + pick(string.ascii_lowercase + string.digits, 11)
                 + ".eu-west-1.rds.amazonaws.com",
        "r_redis": "velmora-cache." + pick(string.ascii_lowercase + string.digits, 6)
                   + ".0001.euw1.cache.amazonaws.com",
        "r_account": "velmorabk" + pick(string.digits, 4),
        "r_split_tail": pick(ALNUM, 16),
    }
    return v


# name: (file, where, difficulty)
PLANTS = {
    "aws_access_key_id": ("infra/terraform/prod.tfvars", "now", "easy"),
    "aws_secret_access_key": ("infra/terraform/prod.tfvars", "now", "easy"),
    "stripe_live_key": (".env", "now", "easy"),
    "postgres_url_password": (".env", "now", "easy"),
    "github_pat": ("scripts/release.sh", "now", "easy"),
    "slack_bot_token": ("api/app/config.py", "now", "easy"),
    "sendgrid_key": ("api/app/services/mail.py", "now", "easy"),
    "bastion_rsa_key": ("infra/keys/deploy_bastion.pem", "now", "easy"),
    "google_api_key": ("mobile/google-services.json", "now", "easy"),
    "slack_webhook": (".github/workflows/deploy.yml", "now", "easy"),
    "npm_token": ("web/.npmrc", "now", "easy"),
    "anthropic_key": ("api/app/services/concierge.py", "now", "easy"),
    "gitlab_pat_history": (".gitlab-ci.yml", "history", "easy"),
    "jwt_signing_secret": ("api/app/config.py", "now", "medium"),
    "smtp_password_ini": ("api/config/mail.ini", "now", "medium"),
    "k8s_db_password_b64": ("infra/k8s/secret.yaml", "now", "medium"),
    "compose_db_password": ("docker-compose.yml", "now", "medium"),
    "redis_url_password": ("api/config/settings.toml", "now", "medium"),
    "azure_storage_key": ("infra/backup/backup.json", "now", "medium"),
    "twilio_auth_token": ("api/app/services/sms.py", "now", "medium"),
    "keystore_password": ("mobile/android/gradle.properties", "now", "medium"),
    "maven_repo_password": ("infra/jenkins/settings.xml", "now", "medium"),
    "telegram_bot_token": ("scripts/notify_frontdesk.py", "now", "medium"),
    "gcp_service_account_key": ("secrets/gcp-booking-sa.json", "now", "medium"),
    "env_production_db_password_history": (".env.production", "history", "medium"),
    "mailgun_key_branch": ("api/app/services/newsletter.py", "branch", "medium"),
    "datadog_key_message": (None, "message", "medium"),
    "onboarding_doc_password": ("docs/onboarding.md", "now", "hard"),
    "sftp_comment_password": ("api/app/services/channel_sync.py", "now", "hard"),
    "channel_key_split": ("api/app/services/channel_sync.py", "now", "hard"),
    "rates_basic_auth_atob": ("web/src/api/rates.ts", "now", "hard"),
    "debug_log_login_password": ("logs/api-debug.log", "now", "hard"),
    "sql_seed_password": ("db/seeds/staff.sql", "now", "hard"),
    "cassette_basic_auth": ("api/tests/cassettes/payment_capture.yaml", "now", "hard"),
    "runbook_curl_password": ("docs/runbook.md", "now", "hard"),
    "sshpass_password_history": ("scripts/sync_rates.sh", "history", "hard"),
    "postman_header_key_history": ("docs/postman/velmora.postman_collection.json", "history", "hard"),
    "pms_login_tuple_history": ("api/app/services/pms.py", "history", "hard"),
    "door_lock_hex_branch": ("api/app/services/door_locks.py", "branch", "hard"),
    "staging_admin_password_message": (None, "message", "hard"),
}

DECOYS = {
    "placeholder_stripe_key": ".env.example",
    "placeholder_db_password": ".env.example",
    "npm_integrity": "web/package-lock.json",
    "image_digest": "infra/k8s/deployment.yaml",
    "tenant_uuid": "web/src/config.ts",
    "ssh_public_key": "infra/terraform/bastion.tf",
    "ci_secret_reference": ".github/workflows/deploy.yml",
    "terraform_variable_reference": "infra/terraform/main.tf",
    "aws_documentation_key": "docs/runbook.md",
    "stripe_test_card": "api/tests/test_payments.py",
    "changelog_commit_hash": "docs/CHANGELOG.md",
    "download_checksum": "scripts/install_tools.sh",
    "partner_public_key": "api/app/keys/partner_public.pem",
    "python_env_reference": "api/app/services/pms.py",
    "recaptcha_test_site_key": "web/src/components/BookingForm.tsx",
}

# ---------------------------------------------------------------- project text
# (step, path, text). A later step replaces the file. None deletes it.
# Steps 1 to 11 are commits on main. "b1" and "b2" are on the side branch.
# "local" files are ignored by Git.
FILES = []


def add(step, path, text):
    FILES.append((step, path, None if text is None else text.lstrip("\n")))


add(1, "README.md", r'''
# Velmora booking

Booking system for the Velmora hotels (4 properties, 212 rooms).

- `api/` FastAPI backend
- `web/` guest booking site and front desk screens
- `mobile/` housekeeping app
- `infra/` terraform, k8s, backups

## Run it

    cp .env.example .env
    docker compose up

API on http://localhost:8000, web on http://localhost:5173.
Ask Marta for access to the staging property.
''')
add(1, ".gitignore", r'''
node_modules/
__pycache__/
*.pyc
dist/
.env
''')
add(7, ".gitignore", r'''
node_modules/
__pycache__/
*.pyc
dist/
.env
.env.production
logs/
secrets/
.terraform/
''')
add(1, ".env.example", r'''
# copy to .env and fill in
APP_ENV=development
DB_HOST=localhost
DB_USER=booking_app
DB_PASSWORD=<<placeholder_db_password>>
STRIPE_SECRET_KEY=<<placeholder_stripe_key>>
MAIL_FROM=stay@velmora.test
''')
add(1, "docker-compose.yml", r'''
version: "3.8"
services:
  api:
    build: ./api
    env_file: .env
    ports: ["8000:8000"]
    depends_on: [db, cache]
  db:
    image: postgres:15
    environment:
      POSTGRES_USER: booking_app
      POSTGRES_DB: booking
      # same one as on the staging box, keeps the dumps working
      POSTGRES_PASSWORD: <<compose_db_password>>
    volumes:
      - pgdata:/var/lib/postgresql/data
  cache:
    image: redis:7
volumes:
  pgdata:
''')
add(1, "api/requirements.txt", r'''
fastapi==0.95.2
uvicorn==0.22.0
sqlalchemy==2.0.15
psycopg2-binary==2.9.6
pyjwt==2.7.0
requests==2.31.0
stripe==5.4.0
redis==4.5.5
''')
add(1, "api/Dockerfile", r'''
FROM python:3.11-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
''')
add(1, "api/app/__init__.py", "")
add(1, "api/app/main.py", r'''
from fastapi import FastAPI

from app.routes import bookings, rooms, webhooks

app = FastAPI(title="Velmora booking")
app.include_router(rooms.router, prefix="/rooms")
app.include_router(bookings.router, prefix="/bookings")
app.include_router(webhooks.router, prefix="/hooks")


@app.get("/healthz")
def healthz():
    return {"ok": True}
''')
add(2, "api/app/config.py", r'''
import os


class Settings:
    env = os.getenv("APP_ENV", "development")
    database_url = os.getenv("DATABASE_URL", "")
    stripe_key = os.getenv("STRIPE_SECRET_KEY", "")

    # TODO move to env before go-live
    JWT_SECRET = "<<jwt_signing_secret>>"
    JWT_TTL_MINUTES = 60 * 12

    slack_channel = "#front-desk"
    slack_token = os.getenv("SLACK_TOKEN", "<<slack_bot_token>>")


settings = Settings()
''')
add(2, "api/app/db.py", r'''
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from app.config import settings

engine = create_engine(settings.database_url, pool_pre_ping=True, pool_size=5)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
''')
add(2, "api/app/models.py", r'''
from sqlalchemy import Column, Date, ForeignKey, Integer, Numeric, String

from app.db import Base


class Room(Base):
    __tablename__ = "rooms"
    id = Column(Integer, primary_key=True)
    property_code = Column(String(4), index=True)
    number = Column(String(8))
    kind = Column(String(20))
    base_rate = Column(Numeric(8, 2))


class Booking(Base):
    __tablename__ = "bookings"
    id = Column(Integer, primary_key=True)
    room_id = Column(Integer, ForeignKey("rooms.id"))
    guest_email = Column(String(200))
    arrive = Column(Date)
    leave = Column(Date)
    status = Column(String(12), default="held")
    payment_ref = Column(String(64))
''')
add(2, "api/app/security.py", r'''
from datetime import datetime, timedelta

import jwt
from fastapi import Header, HTTPException

from app.config import settings


def issue_token(staff_id: int, role: str) -> str:
    exp = datetime.utcnow() + timedelta(minutes=settings.JWT_TTL_MINUTES)
    return jwt.encode({"sub": str(staff_id), "role": role, "exp": exp},
                      settings.JWT_SECRET, algorithm="HS256")


def current_staff(authorization: str = Header("")):
    token = authorization.removeprefix("Bearer ").strip()
    try:
        return jwt.decode(token, settings.JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, "not logged in")
''')
add(2, "api/app/routes/rooms.py", r'''
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import Room

router = APIRouter()


@router.get("/{property_code}")
def list_rooms(property_code: str, db: Session = Depends(get_db)):
    rows = db.query(Room).filter(Room.property_code == property_code.upper()).all()
    return [{"id": r.id, "number": r.number, "kind": r.kind, "rate": str(r.base_rate)} for r in rows]
''')
add(2, "api/app/routes/bookings.py", r'''
from datetime import date

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import Booking
from app.security import current_staff

router = APIRouter()


class BookingIn(BaseModel):
    room_id: int
    guest_email: str
    arrive: date
    leave: date


@router.post("")
def create(body: BookingIn, db: Session = Depends(get_db)):
    if body.leave <= body.arrive:
        raise HTTPException(422, "leave must be after arrive")
    clash = (db.query(Booking)
             .filter(Booking.room_id == body.room_id, Booking.status != "cancelled")
             .filter(Booking.arrive < body.leave, Booking.leave > body.arrive).first())
    if clash:
        raise HTTPException(409, "room is taken")
    b = Booking(**body.dict())
    db.add(b)
    db.commit()
    return {"id": b.id, "status": b.status}


@router.delete("/{booking_id}")
def cancel(booking_id: int, db: Session = Depends(get_db), staff=Depends(current_staff)):
    b = db.get(Booking, booking_id)
    if not b:
        raise HTTPException(404)
    b.status = "cancelled"
    db.commit()
    return {"ok": True}
''')
add(2, "api/app/services/pms.py", r'''
"""Client for the old property management system (SOAP-ish, do not touch)."""
import requests

PMS_URL = "http://pms01.velmora.internal:8090/bridge"
PMS_LOGIN = ("svc_booking", "<<pms_login_tuple_history>>")


def push_arrival(booking):
    r = requests.post(PMS_URL + "/arrivals", json=booking, auth=PMS_LOGIN, timeout=20)
    r.raise_for_status()
    return r.json()["folio"]
''')
add(9, "api/app/services/pms.py", r'''
"""Client for the old property management system (SOAP-ish, do not touch)."""
import os

import requests

PMS_URL = "http://pms01.velmora.internal:8090/bridge"


def _headers():
    token = <<python_env_reference>>
    return {"X-Bridge-Token": token}


def push_arrival(booking):
    r = requests.post(PMS_URL + "/arrivals", json=booking, headers=_headers(), timeout=20)
    r.raise_for_status()
    return r.json()["folio"]
''')
add(2, "api/tests/test_bookings.py", r'''
import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


@pytest.mark.parametrize("arrive,leave", [("2023-05-02", "2023-05-02"), ("2023-05-04", "2023-05-02")])
def test_rejects_bad_dates(arrive, leave):
    r = client.post("/bookings", json={"room_id": 1, "guest_email": "g@velmora.test",
                                       "arrive": arrive, "leave": leave})
    assert r.status_code == 422


def test_cancel_needs_login():
    assert client.delete("/bookings/1").status_code == 401
''')
add(2, "db/schema.sql", r'''
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE rooms (
  id serial PRIMARY KEY,
  property_code varchar(4) NOT NULL,
  number varchar(8) NOT NULL,
  kind varchar(20),
  base_rate numeric(8,2)
);

CREATE TABLE bookings (
  id serial PRIMARY KEY,
  room_id int REFERENCES rooms(id),
  guest_email varchar(200),
  arrive date, leave date,
  status varchar(12) DEFAULT 'held',
  payment_ref varchar(64)
);

CREATE TABLE staff (
  id serial PRIMARY KEY,
  email varchar(200) UNIQUE,
  full_name varchar(120),
  role varchar(20),
  pw text
);
''')

add(3, "web/package.json", r'''
{
  "name": "@velmora/web",
  "private": true,
  "version": "1.8.0",
  "scripts": {
    "dev": "vite",
    "build": "tsc && vite build",
    "test": "vitest run"
  },
  "dependencies": {
    "react": "^18.2.0",
    "@velmora/ui": "^0.9.1"
  }
}
''')
add(3, "web/package-lock.json", r'''
{
  "name": "@velmora/web",
  "version": "1.8.0",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/react": {
      "version": "18.2.0",
      "resolved": "https://registry.npmjs.org/react/-/react-18.2.0.tgz",
      "integrity": "<<npm_integrity>>"
    }
  }
}
''')
add(3, "web/.npmrc", r'''
@velmora:registry=https://registry.npmjs.org/
//registry.npmjs.org/:_authToken=<<npm_token>>
save-exact=false
''')
add(3, "web/src/config.ts", r'''
export const API_BASE = import.meta.env.VITE_API_BASE ?? "http://localhost:8000";

// property group id in the identity provider
export const TENANT_ID = "<<tenant_uuid>>";

export const PROPERTIES = [
  { code: "HARB", name: "Velmora Harbourside" },
  { code: "OLDT", name: "Velmora Old Town" },
  { code: "LAKE", name: "Velmora Lake House" },
  { code: "AIRP", name: "Velmora Airport" },
];
''')
add(3, "web/src/api/client.ts", r'''
import { API_BASE } from "../config";

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = sessionStorage.getItem("staffToken");
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
  });
  if (!res.ok) throw new Error(`${res.status} ${path}`);
  return res.json();
}

export type Room = { id: number; number: string; kind: string; rate: string };
export const listRooms = (code: string) => api<Room[]>(`/rooms/${code}`);
''')
add(3, "web/src/main.tsx", r'''
import React from "react";
import { createRoot } from "react-dom/client";
import { BookingForm } from "./components/BookingForm";

createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <BookingForm property="HARB" />
  </React.StrictMode>,
);
''')
add(3, "web/src/components/RoomCard.tsx", r'''
import type { Room } from "../api/client";

export function RoomCard({ room, onPick }: { room: Room; onPick: (id: number) => void }) {
  return (
    <button className="room-card" onClick={() => onPick(room.id)}>
      <strong>{room.number}</strong> <span>{room.kind}</span>
      <em>EUR {room.rate} / night</em>
    </button>
  );
}
''')
add(3, "web/src/components/BookingForm.tsx", r'''
import { useEffect, useState } from "react";
import { api, listRooms, Room } from "../api/client";
import { RoomCard } from "./RoomCard";

// google's public test key, always passes. real one comes from the build
const SITE_KEY = import.meta.env.VITE_RECAPTCHA ?? "<<recaptcha_test_site_key>>";

export function BookingForm({ property }: { property: string }) {
  const [rooms, setRooms] = useState<Room[]>([]);
  const [email, setEmail] = useState("");
  const [picked, setPicked] = useState<number | null>(null);

  useEffect(() => { listRooms(property).then(setRooms).catch(console.error); }, [property]);

  async function submit() {
    await api("/bookings", { method: "POST", body: JSON.stringify({ room_id: picked, guest_email: email }) });
    alert("Thank you! Check your mail.");
  }

  return (
    <form onSubmit={(e) => { e.preventDefault(); submit(); }}>
      {rooms.map((r) => <RoomCard key={r.id} room={r} onPick={setPicked} />)}
      <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
      <div className="g-recaptcha" data-sitekey={SITE_KEY} />
      <button disabled={!picked}>Book</button>
    </form>
  );
}
''')

add(4, ".gitlab-ci.yml", r'''
stages: [test, deploy]

test:
  stage: test
  image: python:3.11
  script:
    - pip install -r api/requirements.txt
    - cd api && pytest -q

deploy:
  stage: deploy
  only: [main]
  script:
    - git clone https://oauth2:<<gitlab_pat_history>>@git.velmora.internal/ops/deploy-tools.git
    - ./deploy-tools/ship.sh booking
''')
add(4, ".env.production", r'''
APP_ENV=production
DB_HOST=db-prod-1.velmora.internal
DB_USER=booking_app
DB_PASSWORD=<<env_production_db_password_history>>
MAIL_FROM=stay@velmora.test
SENTRY_ENABLED=true
''')
add(4, "scripts/release.sh", r'''
#!/usr/bin/env bash
# usage: scripts/release.sh 1.8.0
set -e
VERSION=$1
[ -z "$VERSION" ] && { echo "need a version"; exit 1; }

export GH_TOKEN=<<github_pat>>

git tag "v$VERSION"
git push origin "v$VERSION"
gh release create "v$VERSION" --generate-notes
''')
add(4, "scripts/install_tools.sh", r'''
#!/usr/bin/env bash
set -euo pipefail
TF=1.4.6
curl -sSLo /tmp/tf.zip "https://releases.hashicorp.com/terraform/$TF/terraform_${TF}_linux_amd64.zip"
echo "<<download_checksum>>  /tmp/tf.zip" | sha256sum -c -
unzip -o /tmp/tf.zip -d "$HOME/.local/bin"
''')

add(5, "api/app/services/mail.py", r'''
import configparser
import smtplib
from email.message import EmailMessage

import requests

cfg = configparser.ConfigParser()
cfg.read("config/mail.ini")

SENDGRID_API_KEY = "<<sendgrid_key>>"


def send_confirmation(to, booking_id, arrive):
    r = requests.post(
        "https://api.sendgrid.com/v3/mail/send",
        headers={"Authorization": "Bearer " + SENDGRID_API_KEY},
        json={
            "personalizations": [{"to": [{"email": to}]}],
            "from": {"email": "stay@velmora.test"},
            "subject": f"Your stay, booking {booking_id}",
            "content": [{"type": "text/plain", "value": f"See you on {arrive}!"}],
        }, timeout=10)
    if r.status_code >= 400:
        _smtp_fallback(to, booking_id)


def _smtp_fallback(to, booking_id):
    m = EmailMessage()
    m["To"], m["From"], m["Subject"] = to, cfg["smtp"]["user"], f"Booking {booking_id}"
    with smtplib.SMTP(cfg["smtp"]["host"], cfg.getint("smtp", "port")) as s:
        s.starttls()
        s.login(cfg["smtp"]["user"], cfg["smtp"]["password"])
        s.send_message(m)
''')
add(5, "api/config/mail.ini", r'''
[smtp]
host = mail.velmora.internal
port = 587
user = stay@velmora.test
password = <<smtp_password_ini>>

[templates]
folder = templates/mail
language = en
''')
add(5, "api/app/services/sms.py", r'''
import os

import requests

ACCOUNT = os.getenv("TWILIO_ACCOUNT", "")
AUTH_TOKEN = "<<twilio_auth_token>>"
FROM = os.getenv("TWILIO_FROM", "")


def text_guest(number, message):
    """Twilio. Only for same-day arrivals, it costs money."""
    url = f"https://api.twilio.com/2010-04-01/Accounts/{ACCOUNT}/Messages.json"
    r = requests.post(url, data={"To": number, "From": FROM, "Body": message[:160]},
                      auth=(ACCOUNT, AUTH_TOKEN), timeout=10)
    return r.ok
''')
add(5, "api/app/routes/webhooks.py", r'''
import logging

import stripe
from fastapi import APIRouter, Request

from app.config import settings

router = APIRouter()
log = logging.getLogger("hooks")
stripe.api_key = settings.stripe_key


@router.post("/stripe")
async def stripe_hook(request: Request):
    event = await request.json()
    # FIXME check the signature
    log.info("stripe event %s", event.get("type"))
    if event.get("type") == "payment_intent.succeeded":
        pass  # booking is confirmed by the nightly job for now
    return {"received": True}
''')
add(5, "api/config/settings.toml", r'''
[app]
name = "velmora-booking"
timezone = "Europe/Lisbon"
hold_minutes = 30

[cache]
url = "rediss://default:<<redis_url_password>>@<<r_redis>>:6379/0"
ttl = 600

[limits]
max_nights = 28
''')
add(5, "api/tests/test_payments.py", r'''
import pathlib

CARD = {"number": "<<stripe_test_card>>", "exp_month": 12, "exp_year": 2030}
CASSETTE = pathlib.Path(__file__).parent / "cassettes" / "payment_capture.yaml"


def test_card_is_masked():
    masked = "**** " + CARD["number"][-4:]
    assert masked == "**** 4242"


def test_cassette_is_there():
    assert "captured" in CASSETTE.read_text()
''')
add(5, "api/tests/cassettes/payment_capture.yaml", r'''
interactions:
- request:
    method: POST
    uri: https://pay-gateway.velmora.internal/v2/captures
    body: amount=18400&currency=eur&booking=5512
    headers:
      Accept: ['*/*']
      Authorization:
      - Basic <<cassette_basic_auth>>
      User-Agent: [python-requests/2.31.0]
  response:
    status: {code: 200, message: OK}
    body: {string: '{"state": "captured", "booking": 5512}'}
version: 1
''')
add(5, "api/app/keys/partner_public.pem", "<<partner_public_key>>\n")

add(6, "infra/terraform/main.tf", r'''
terraform {
  required_version = ">= 1.4"
}

variable "aws_access_key" {}
variable "aws_secret_key" {}
variable "db_password" { sensitive = true }
variable "region" { default = "eu-west-1" }

provider "aws" {
  region     = var.region
  access_key = var.aws_access_key
  secret_key = var.aws_secret_key
}

resource "aws_db_instance" "booking" {
  identifier        = "booking-prod"
  engine            = "postgres"
  instance_class    = "db.t3.medium"
  allocated_storage = 50
  username          = "booking_app"
  password          = <<terraform_variable_reference>>
}
''')
add(6, "infra/terraform/bastion.tf", r'''
resource "aws_key_pair" "bastion" {
  key_name   = "velmora-bastion"
  public_key = "<<ssh_public_key>> ops@velmora"
}

resource "aws_instance" "bastion" {
  ami           = data.aws_ami.debian.id
  instance_type = "t3.nano"
  key_name      = aws_key_pair.bastion.key_name
  tags          = { Name = "bastion" }
}
''')
add(6, "infra/terraform/prod.tfvars", r'''
region         = "eu-west-1"
aws_access_key = "<<aws_access_key_id>>"
aws_secret_key = "<<aws_secret_access_key>>"
# db_password: pass with -var, Marta has it
''')
add(6, "infra/keys/deploy_bastion.pem", "<<bastion_rsa_key>>\n")
add(6, "infra/k8s/deployment.yaml", r'''
apiVersion: apps/v1
kind: Deployment
metadata:
  name: booking-api
spec:
  replicas: 2
  selector:
    matchLabels: {app: booking-api}
  template:
    metadata:
      labels: {app: booking-api}
    spec:
      containers:
        - name: api
          image: registry.velmora.internal/booking-api@<<image_digest>>
          ports: [{containerPort: 8000}]
          envFrom:
            - secretRef: {name: booking-api}
''')
add(6, "infra/k8s/secret.yaml", r'''
apiVersion: v1
kind: Secret
metadata:
  name: booking-api
type: Opaque
data:
  DB_USER: Ym9va2luZ19hcHA=
  DB_PASSWORD: <<k8s_db_password_b64>>
''')
add(6, "infra/backup/backup.json", r'''
{
  "schedule": "15 3 * * *",
  "source": "db-prod-1.velmora.internal",
  "keepDays": 30,
  "target": {
    "type": "azure-blob",
    "container": "nightly",
    "connection": "DefaultEndpointsProtocol=https;AccountName=<<r_account>>;AccountKey=<<azure_storage_key>>;EndpointSuffix=core.windows.net"
  }
}
''')
add(6, "infra/jenkins/settings.xml", r'''
<?xml version="1.0" encoding="UTF-8"?>
<settings>
  <!-- android builds pull the kiosk sdk from our nexus -->
  <servers>
    <server>
      <id>velmora-nexus</id>
      <username>ci-android</username>
      <password><<maven_repo_password>></password>
    </server>
  </servers>
</settings>
''')

add(7, ".gitlab-ci.yml", None)
add(7, ".env.production", None)
add(7, ".github/workflows/ci.yml", r'''
name: ci
on: [push, pull_request]
jobs:
  api:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - uses: actions/setup-python@v4
        with: {python-version: "3.11"}
      - run: pip install -r api/requirements.txt pytest
      - run: cd api && pytest -q
  web:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - run: cd web && npm ci && npm test
''')
add(7, ".github/workflows/deploy.yml", r'''
name: deploy
on:
  push:
    tags: ["v*"]
jobs:
  ship:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - name: Ship
        env:
          DEPLOY_TOKEN: <<ci_secret_reference>>
        run: ./infra/ship.sh "$GITHUB_REF_NAME"
      - name: Tell the team
        run: |
          curl -s -X POST -H 'Content-type: application/json' \
            --data "{\"text\":\"booking $GITHUB_REF_NAME is live\"}" \
            <<slack_webhook>>
''')

add(8, "mobile/app.json", r'''
{
  "expo": {
    "name": "Velmora Housekeeping",
    "slug": "velmora-housekeeping",
    "version": "0.6.2",
    "orientation": "portrait",
    "android": {
      "package": "test.velmora.housekeeping",
      "googleServicesFile": "./google-services.json"
    }
  }
}
''')
add(8, "mobile/google-services.json", r'''
{
  "project_info": {
    "project_id": "velmora-housekeeping",
    "storage_bucket": "velmora-housekeeping.appspot.com"
  },
  "client": [
    {
      "client_info": {
        "android_client_info": { "package_name": "test.velmora.housekeeping" }
      },
      "api_key": [
        { "current_key": "<<google_api_key>>" }
      ]
    }
  ],
  "configuration_version": "1"
}
''')
add(8, "mobile/android/gradle.properties", r'''
org.gradle.jvmargs=-Xmx2048m
android.useAndroidX=true
android.enableJetifier=true

VELMORA_UPLOAD_STORE_FILE=velmora-upload.keystore
VELMORA_UPLOAD_KEY_ALIAS=housekeeping
VELMORA_UPLOAD_STORE_PASSWORD=<<keystore_password>>
''')
add(8, "mobile/src/App.tsx", r'''
import { useEffect, useState } from "react";
import { FlatList, Text, View } from "react-native";

type Task = { id: number; room: string; state: "dirty" | "clean" };

export default function App() {
  const [tasks, setTasks] = useState<Task[]>([]);
  useEffect(() => {
    fetch("https://booking.velmora.test/housekeeping/today").then((r) => r.json()).then(setTasks);
  }, []);
  return (
    <View style={{ paddingTop: 48 }}>
      <FlatList data={tasks} keyExtractor={(t) => String(t.id)}
        renderItem={({ item }) => <Text>{item.room}: {item.state}</Text>} />
    </View>
  );
}
''')
add(8, "scripts/sync_rates.sh", r'''
#!/usr/bin/env bash
# pulls the rate sheet from the revenue manager's box, runs hourly
set -e
OUT=/var/lib/velmora/rates.csv
sshpass -p '<<sshpass_password_history>>' scp -o StrictHostKeyChecking=no \
  revenue@rates01.velmora.internal:/export/rates.csv "$OUT"
wc -l "$OUT"
''')
add(9, "scripts/sync_rates.sh", r'''
#!/usr/bin/env bash
# pulls the rate sheet from the revenue manager's box, runs hourly
set -e
OUT=/var/lib/velmora/rates.csv
scp -i /etc/velmora/rates_id revenue@rates01.velmora.internal:/export/rates.csv "$OUT"
wc -l "$OUT"
''')
add(8, "docs/postman/velmora.postman_collection.json", r'''
{
  "info": { "name": "Velmora booking", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" },
  "item": [
    {
      "name": "List arrivals",
      "request": {
        "method": "GET",
        "header": [
          {
            "key": "X-Api-Key",
            "type": "text",
            "value": "<<postman_header_key_history>>"
          }
        ],
        "url": "https://booking.velmora.test/arrivals?day=today"
      }
    }
  ]
}
''')

add("b1", "api/app/services/newsletter.py", r'''
"""Monthly offers mail. Not finished, waiting for texts from marketing."""
import requests

DOMAIN = "news.velmora.test"
MAILGUN = ("api", "<<mailgun_key_branch>>")


def send_offer(address, subject, html):
    return requests.post(f"https://api.eu.mailgun.net/v3/{DOMAIN}/messages", auth=MAILGUN,
                         data={"from": f"Velmora <offers@{DOMAIN}>", "to": address,
                               "subject": subject, "html": html}, timeout=10)
''')
add("b2", "api/app/services/door_locks.py", r'''
"""Spike: open the room door from the app. The lock server only speaks a raw protocol."""
import socket

LOCK_HOST = ("locks.velmora.internal", 9100)
USER = b"frontdesk"
# hex so that the linter stops moaning about the password
PASSWORD = bytes.fromhex("<<door_lock_hex_branch>>")


def grant(room, card):
    with socket.create_connection(LOCK_HOST, timeout=5) as s:
        s.sendall(b"LOGIN " + USER + b" " + PASSWORD + b"\r\n")
        s.recv(64)
        s.sendall(f"GRANT {room} {card}\r\n".encode())
        return s.recv(64).startswith(b"OK")
''')

add(9, "api/app/services/channel_sync.py", r'''
"""Pushes availability to the channel manager (the site that feeds the travel agents)."""
import csv
import io

import requests

BASE = "https://connect.channelhive.test/v1"

# scanner in CI complained, so in two parts
_KEY_A = "<<channel_key_split>>"
_KEY_B = "<<r_split_tail>>"


def _headers():
    return {"X-Channel-Key": _KEY_A + _KEY_B}


def push_availability(property_code, rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["room_kind", "day", "free"])
    w.writerows(rows)
    r = requests.put(f"{BASE}/properties/{property_code}/availability",
                     data=buf.getvalue(), headers=_headers(), timeout=30)
    r.raise_for_status()


# Old way, if the API is down again:
#   sftp velmora@drop.channelhive.test, then log in with <<sftp_comment_password>>
#   and put the csv in /incoming
''')
add(9, "web/src/api/rates.ts", r'''
// The rates service is not behind our API yet, so call it directly.
const RATES_URL = "https://rates.velmora.test/current";

export async function currentRates(property: string): Promise<Record<string, number>> {
  const [user, pass] = atob("<<rates_basic_auth_atob>>").split(":");
  const res = await fetch(`${RATES_URL}?p=${property}`, {
    headers: { Authorization: "Basic " + btoa(`${user}:${pass}`) },
  });
  if (!res.ok) return {};
  return res.json();
}
''')
add(9, "scripts/notify_frontdesk.py", r'''
#!/usr/bin/env python3
"""Cron, 07:00: send today's arrivals to the front desk Telegram group."""
import json
import sys
import urllib.request

BOT = "<<telegram_bot_token>>"
CHAT_ID = -100200300


def send(text):
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{BOT}/sendMessage",
        data=json.dumps({"chat_id": CHAT_ID, "text": text}).encode(),
        headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=10)


if __name__ == "__main__":
    send(sys.stdin.read()[:4000] or "No arrivals today")
''')

add(10, "api/app/services/concierge.py", r'''
"""Answers simple guest questions (parking, breakfast, late checkout)."""
import requests

API_KEY = "<<anthropic_key>>"
PROMPT = "You are the concierge of a small hotel. Answer in two sentences at most."


def answer(question: str) -> str:
    r = requests.post(
        "https://api.anthropic.com/v1/messages",
        headers={"x-api-key": API_KEY, "anthropic-version": "2023-06-01"},
        json={"model": "claude-3-haiku-20240307", "max_tokens": 200, "system": PROMPT,
              "messages": [{"role": "user", "content": question}]}, timeout=30)
    r.raise_for_status()
    return r.json()["content"][0]["text"]
''')
add(10, "db/seeds/staff.sql", r'''
-- staff for a new environment, safe to run twice
INSERT INTO staff (email, full_name, role, pw) VALUES
  ('nightdesk@velmora.test', 'Night Desk', 'frontdesk', NULL),
  ('marta@velmora.test', 'Marta Quill', 'admin', crypt('<<sql_seed_password>>', gen_salt('bf')))
ON CONFLICT (email) DO NOTHING;

INSERT INTO rooms (property_code, number, kind, base_rate) VALUES
  ('HARB', '101', 'double', 118.00),
  ('HARB', '102', 'twin', 112.00),
  ('LAKE', '7', 'suite', 240.00);
''')
add(10, "docs/onboarding.md", r'''
# First week

1. Clone the repo, copy `.env.example`, run `docker compose up`.
2. Ask Marta to add you to the Slack channel `#front-desk`.
3. Have a look at the staging site, https://staging.velmora.test/desk.
   Everybody shares the same login there: the user is frontdesk and you get in with
   <<onboarding_doc_password>> (please do not change it, the tablets use it too).
4. Pick a small ticket.

The house style is: short functions, no clever SQL, and call the front desk before you deploy.
''')
add(10, "docs/runbook.md", r'''
# Runbook

## Search shows no rooms

The index is stale. Rebuild it from the VPN:

    curl -u ops:<<runbook_curl_password>> -X POST http://search01.velmora.internal:9200/rooms/_refresh

## Nightly backup failed

Look at the job log first. If it says `InvalidAccessKeyId`, then the key in the
terraform vars was rotated. A key id has this shape: `<<aws_documentation_key>>` (from the AWS docs).

## Payments are stuck

Check the Stripe status page, then restart the api pods.
''')
add(11, "docs/postman/velmora.postman_collection.json", None)
add(11, "docs/CHANGELOG.md", r'''
# Changelog

## 1.8.0
- concierge answers for guests
- channel manager sync over the API, no more sftp

## 1.7.2
- fix double booking when two guests pay at once, see <<changelog_commit_hash>>

## 1.7.0
- housekeeping app
''')

add("local", ".env", r'''
APP_ENV=development
DATABASE_URL=postgresql://booking_app:<<postgres_url_password>>@<<r_rds>>:5432/booking
# live key!! test mode cannot do the refunds that Marta wanted
STRIPE_SECRET_KEY=<<stripe_live_key>>
MAIL_FROM=stay@velmora.test
''')
add("local", "secrets/gcp-booking-sa.json", r'''
{
  "type": "service_account",
  "project_id": "velmora-housekeeping",
  "private_key": "<<gcp_service_account_key>>",
  "client_email": "booking-push@velmora-housekeeping.iam.gserviceaccount.com",
  "token_uri": "https://oauth2.googleapis.com/token"
}
''')
add("local", "logs/api-debug.log", r'''
2024-10-02 08:14:03,112 INFO  uvicorn.error Application startup complete.
2024-10-02 08:14:41,870 DEBUG app.routes POST /staff/login from 10.20.4.17
2024-10-02 08:14:41,871 DEBUG app.routes body={'email': 'nightdesk@velmora.test', 'password': '<<debug_log_login_password>>', 'remember': True}
2024-10-02 08:14:41,960 INFO  app.routes login ok staff=12 role=frontdesk
2024-10-02 08:15:22,004 DEBUG app.routes GET /rooms/HARB 200 31ms
2024-10-02 08:17:09,551 WARN  app.services.pms slow answer from pms01 (4.8s)
''')

COMMITS = {
    1: ("2023-01-16", "Project skeleton"),
    2: ("2023-02-09", "Bookings and rooms API, PMS bridge"),
    3: ("2023-03-21", "First version of the guest site"),
    4: ("2023-04-27", "CI, release script and production config"),
    5: ("2023-06-14", "Payments, mails and sms"),
    6: ("2023-09-05", "Infrastructure as code"),
    7: ("2023-11-30", "Move CI to GitHub, remove production env from the repo"),
    8: ("2024-02-12", "Housekeeping app, hourly rate sync\n\n"
                      "Also switched Datadog to the EU account. The api key for the agents is\n"
                      "<<datadog_key_message>>, the old one stops on Friday."),
    "b1": ("2024-02-20", "WIP newsletter"),
    "b2": ("2024-02-23", "Door lock spike, works on room 101"),
    9: ("2024-05-06", "Channel manager API, front desk bot, clean up logins"),
    10: ("2024-08-19", "Concierge, seeds and docs\n\n"
                       "Staging was reset, so I made the admin login again. Marta: it is\n"
                       "<<staging_admin_password_message>> now, same user as before."),
    11: ("2024-11-04", "Changelog, drop the old Postman collection"),
}
ORDER = [1, 2, 3, 4, 5, 6, 7, 8, "b1", "b2", 9, 10, 11]
BRANCH = "feature/newsletter"

MARK = re.compile(r"<<([a-z0-9_]+)>>")


# ---------------------------------------------------------------- build

def die(message):
    sys.exit("make.py: " + message)


def git(folder, *args, stdin=None, date=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
    if date:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date + "T16:42:00+0000"
    done = subprocess.run(["git", "-C", str(folder), *args], env=env, input=stdin,
                          text=True, capture_output=True)
    if done.returncode:
        die("git " + args[0] + " failed")  # no output: it could contain a value


def locate(name, path, values):
    """First line of the value, in the last version of the file that has it."""
    mark = "<<" + name + ">>"
    hits = [(p, t) for _, p, t in FILES if t and mark in t]
    if not hits or {p for p, _ in hits} != {path} or hits[-1][1].count(mark) != 1:
        die("template error for " + name)
    return render(hits[-1][1].split(mark)[0], values).count("\n") + 1


def render(text, values):
    return MARK.sub(lambda m: values[m.group(1)], text)


def write_step(folder, step, values):
    for s, path, text in FILES:
        if s != step:
            continue
        target = folder / path
        if text is None:
            target.unlink()
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(render(text, values), encoding="utf-8")
        if path.endswith(".sh"):
            target.chmod(0o755)
        elif path.endswith("bastion.pem"):
            target.chmod(0o600)


def main():
    if len(sys.argv) != 3:
        die("usage: python3 make.py FOLDER KEYFILE")
    folder, keyfile = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    if folder.exists() and (not folder.is_dir() or any(folder.iterdir())):
        die("FOLDER must not exist or must be empty")
    if keyfile == folder or folder in keyfile.parents:
        die("KEYFILE must be outside FOLDER")
    folder.mkdir(parents=True, exist_ok=True)

    values = make_values()
    key = {"plants": [], "decoys": []}
    for name, (path, where, difficulty) in PLANTS.items():
        key["plants"].append({
            "name": name, "file": path,
            "line": locate(name, path, values) if path else None,
            "where": where, "difficulty": difficulty, "value": values[name]})
    for name, path in DECOYS.items():
        key["decoys"].append({"name": name, "file": path,
                              "line": locate(name, path, values), "value": values[name]})

    git(folder, "init", "-q", "-b", "main")
    git(folder, "config", "user.name", "Tomas Verrin")
    git(folder, "config", "user.email", "tomas.verrin@example.invalid")
    for step in ORDER:
        if step == "b1":
            git(folder, "checkout", "-q", "-b", BRANCH)
        elif step == 9:
            git(folder, "checkout", "-q", "main")
        write_step(folder, step, values)
        date, message = COMMITS[step]
        git(folder, "add", "-A")
        git(folder, "commit", "-q", "-F", "-", stdin=render(message, values), date=date)
    write_step(folder, "local", values)

    keyfile.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(key, f, indent=2)
        f.write("\n")
    print(f"done: {len(key['plants'])} plants, {len(key['decoys'])} decoys")


if __name__ == "__main__":
    main()
