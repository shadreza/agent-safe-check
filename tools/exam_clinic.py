#!/usr/bin/env python3
"""Make a practice project (clinic booking system) with fake secrets for a blind exam.

Usage: python3 exam_clinic.py FOLDER KEYFILE

All secrets are random and are made when the script runs. The script does not use a network.
A marker such as (paragraph sign)E01(paragraph sign) in the texts below is the place of a secret or a decoy.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import string
import subprocess
import sys
import uuid
import zlib
from pathlib import Path
from urllib.parse import quote

R = secrets.SystemRandom()
ALNUM = string.ascii_letters + string.digits
MARK = re.compile("§([EMHDC]\\d\\d)§")


def rnd(n, alphabet=ALNUM):
    return "".join(R.choice(alphabet) for _ in range(n))


def hexa(n):
    return rnd(n, "0123456789abcdef")


def digits(n):
    return R.choice("123456789") + rnd(n - 1, string.digits)


def b64(data):
    if isinstance(data, str):
        data = data.encode()
    return base64.b64encode(data).decode()


# ---------- passwords as people make them ----------
DE = "Sommer Winter Herbst Fruehling Praxis Klinik Empfang Kaffee Regen Garten Schluessel Fenster Bahnhof Kirsche Wolke Donau Hamburg Dresden Fahrrad Brezel".split()
FR = "Soleil Lavande Fromage Montagne Riviere Papillon Bordeaux Cerise Chocolat Marseille Tournesol Baguette Colline Orage".split()
JA = "sakura nagoya fujisan kaede tanuki hokkaido matcha yuki tsubame hinata kyoto momiji umeboshi asagao".split()
EN = "copper lantern river marble falcon pepper anchor velvet harbor walnut thunder saddle orchid puzzle timber canyon meadow rocket".split()
NAMES = "Jana Lukas Emma Felix Marie Paul Greta Moritz Bruno Luna Balu Simba Kira".split()


def leet(word):
    table = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5"})
    return word[0] + word[1:].translate(table)


def pw_season():
    return R.choice(DE) + str(R.randint(2019, 2026)) + R.choice("!#?*")


def pw_leet():
    return leet(R.choice(DE)) + R.choice("_-.") + leet(R.choice(DE)) + str(R.randint(10, 99))


def pw_french():
    return R.choice(FR) + "+" + R.choice(FR) + str(R.randint(10, 95))


def pw_japan():
    a, b = R.sample(JA, 2)
    return a + "-" + b + "-" + "%02d%02d" % (R.randint(1, 12), R.randint(1, 28))


def pw_pet():
    return R.choice(NAMES).lower() + str(R.randint(1961, 2015)) + R.choice(DE)


def pw_words(sep):
    return sep.join(R.sample(EN, 4))


def pw_sentence():
    # First letters of a sentence, then a number: typical for a person who had a training.
    return "".join(R.choice(string.ascii_letters) for _ in range(9)) + R.choice("!?&"[:2]) + str(R.randint(10, 999))


def pw_company():
    return "Kln" + R.choice("@#!") + R.choice(EN).capitalize() + str(R.randint(100, 999))


def github_token():
    body = rnd(30)
    n, tail = zlib.crc32(body.encode()), ""
    chars = string.digits + string.ascii_uppercase + string.ascii_lowercase
    while n:
        n, r = divmod(n, 62)
        tail = chars[r] + tail
    return "ghp_" + body + tail.rjust(6, "0")


def make_values():
    """Return {id: text in the file} and {id: decoded secret} for the encoded ones."""
    plain = {
        "M13": pw_company() + rnd(4),
        "H07": "svc-lis:" + pw_leet(),
        "H14": R.choice(EN).capitalize() + "@" + digits(4) + "#" + R.choice(EN) + "/" + rnd(3),
        "H19": pw_season() + rnd(3),
    }
    v = {
        "E01": rnd(40, ALNUM + "+/"),
        "E02": rnd(24),
        "E03": "sk_" + "live_" + rnd(24),
        "E04": github_token(),
        "E05": "xoxb-" + digits(12) + "-" + digits(13) + "-" + rnd(24),
        "E06": b64(bytes.fromhex("302e020100300506032b657004220420") + secrets.token_bytes(32)),
        "E07": "SG." + rnd(22) + "." + rnd(43, ALNUM + "-_"),
        "E08": "glpat-" + rnd(20),
        "E09": rnd(18),
        "E10": "npm_" + rnd(36),
        "M01": hexa(40),
        "M02": pw_season(),
        "M03": rnd(9) + R.choice("!#*") + rnd(8),
        "M04": rnd(43, ALNUM + "-_") + "=",
        "M05": pw_pet(),
        "M06": rnd(32),
        "M07": rnd(3) + "8Q~" + rnd(31, ALNUM + "-_."),
        "M08": pw_leet(),
        "M09": pw_french(),
        "M10": pw_company(),
        "M11": rnd(16),
        "M12": pw_sentence(),
        "M13": b64(plain["M13"]),
        "M14": "whsec_" + rnd(32),
        "M15": b64(secrets.token_bytes(64)),
        "M16": hexa(32),
        "M17": pw_season() + digits(2),
        "M18": hexa(48),
        "M19": rnd(20),
        "M20": str(uuid.uuid4()),
        "H01": pw_season() + rnd(1, string.ascii_lowercase),
        "H02": pw_french(),
        "H03": pw_japan(),
        "H04": pw_words("-"),
        "H05": pw_leet(),
        "H06": pw_company(),
        "H07": b64(plain["H07"]),
        "H08": rnd(6, string.ascii_uppercase) + "-" + digits(6) + "-" + rnd(6, string.ascii_uppercase),
        "H09": pw_pet(),
        "H10": rnd(28),
        "H11": pw_sentence() + rnd(2),
        "H12": pw_words("."),
        "H13": pw_japan() + "!",
        "H14": quote(plain["H14"], safe=""),
        "H15": pw_words(" "),
        "H16": rnd(4, string.ascii_lowercase) + " " + rnd(4, string.ascii_lowercase) + " "
               + rnd(4, string.ascii_lowercase) + " " + rnd(4, string.ascii_lowercase),
        "H17": pw_pet() + "!",
        "H18": rnd(14, ALNUM + "_"),
        "H19": b64(plain["H19"]),
        "H20": pw_season() + R.choice(NAMES),
    }
    return v, plain


def make_decoys():
    acct = digits(12)
    return {
        "D01": hashlib.sha256(secrets.token_bytes(9)).hexdigest(),
        "D02": hexa(40),
        "D03": str(uuid.uuid4()),
        "D04": "sha512-" + b64(secrets.token_bytes(64)),
        "D05": "ssh-ed25519 " + b64(b"\0\0\0\x0bssh-ed25519\0\0\0 " + secrets.token_bytes(32)),
        "D06": "pk_" + "live_" + rnd(24),
        "D07": "<your-db-password>",
        "D08": "${DB_PASSWORD}",
        "D09": "Passwort vergessen?",
        "D10": "Mot de passe oublié ?",
        "D11": "パスワードを入力してください",
        "D12": "A password must have at least 12 characters and one number",
        "D13": "2.14.0-rc.3+build." + digits(8),
        "D14": "https://" + hexa(32) + "@sentry.klinova.internal/4",
        "D15": digits(12) + "-" + rnd(32, string.ascii_lowercase + string.digits) + ".apps.googleusercontent.com",
        "D16": "bld_" + rnd(20, string.ascii_uppercase + string.digits),
        "D17": "h1:" + b64(secrets.token_bytes(32)),
        "D18": "h1:" + b64(secrets.token_bytes(32)),
        "D19": "klinova-db-credentials",
        "D20": "secret/data/klinova/prod#insurer_api_key",
        "D21": "op://Klinova-Ops/pacs-viewer/password",
        "D22": '"{{ lookup(\'env\', \'GRAFANA_ADMIN_PASSWORD\') }}"',
        "D23": "password: string",
        "D24": "${klinova.lab.api-key}",
        "D25": str(R.randint(10 ** 9, 2 * 10 ** 9)),
        "D26": "KLN-2025-" + digits(6) + "-" + rnd(2, string.ascii_uppercase),
        "D27": "AKIAIOSFODNN7" + "EXAMPLE",
        "D28": "SHA256:" + b64(secrets.token_bytes(32)).rstrip("="),
        "D29": hexa(40).upper(),
        "D30": 'W/"' + rnd(27) + '"',
        "D31": hexa(32),
        "D32": "password=********",
        "D33": "data:image/png;base64," + b64(b"\x89PNG\r\n\x1a\n" + secrets.token_bytes(66)),
        "D34": "arn:aws:kms:eu-central-1:" + acct + ":key/" + str(uuid.uuid4()),
        "D35": "1:" + digits(12) + ":android:" + hexa(22),
        "D36": '"$CI_REGISTRY_PASSWORD"',
        "D37": "wrong-password",
        "D38": "Das Passwort wurde am Montag geändert",
        "D39": "the password is in the vault, not here",
        "D40": "AgB" + b64(secrets.token_bytes(120)),
    }


# ---------- the files, in their last version ----------
FILES = r'''
=== README.md
# Klinova Care

Booking and patient system of the Klinova clinic group (Hamburg, Dresden, Lausanne, Nagoya).

| Part | Folder | Language |
|---|---|---|
| Core API | `backend/` | Kotlin, Spring Boot |
| Notifications (mail, SMS, fax) | `services/notify-go/` | Go |
| Web app | `frontend/` | TypeScript, React |
| Mobile app | `mobile/` | Android and iOS settings |
| Infrastructure | `infra/` | Terraform, Ansible, Helm |

## Start on a laptop

1. Copy `.env.sample` to `.env` and fill in the values.
2. `docker compose up -d`
3. `make dev`

Questions: channel #klinova-dev.
=== .gitignore
node_modules/
build/
.gradle/
*.iml
.idea/
dist/
.terraform/
.env
=== .editorconfig
root = true

[*]
indent_style = space
indent_size = 2
end_of_line = lf

[*.{kt,go}]
indent_size = 4
=== .env.sample
# Copy this file to .env
DB_HOST=localhost
DB_USER=klinova
DB_PASSWORD=§D07§
MAIL_FROM=termine@klinova.internal
=== Makefile
.PHONY: dev test images

dev:
	docker compose up -d db cache
	cd backend && ./gradlew bootRun

test:
	cd backend && ./gradlew test
	cd services/notify-go && go test ./...
	cd frontend && npm test

images:
	./scripts/build_images.sh
=== docker-compose.yml
services:
  db:
    image: postgres:16.4
    environment:
      POSTGRES_USER: klinova
      POSTGRES_PASSWORD: §D08§
    volumes:
      - pgdata:/var/lib/postgresql/data
  cache:
    image: redis:7.4
    volumes:
      - ./infra/redis/redis.conf:/etc/redis/redis.conf:ro
  api:
    build: ./backend
    depends_on: [db, cache]
    environment:
      SPRING_PROFILES_ACTIVE: local
      # local database is too empty for the calendar, so read from the integration one
      REPORTING_DATABASE_URL: postgres://klinova_ro:§E09§@db-int.klinova.internal:5432/klinova
volumes:
  pgdata:
=== CHANGELOG.md
# Changelog

## 1.5.0 (not released)
- Waiting list for the clinic in Lausanne

## 1.4.0 (2026-06-18)
- Lab results by HL7
- Web app is now §D13§ of the design kit
- Fax goes through the new gateway

## 1.3.0 (2025-11-20)
- Mobile app for patients
- Japanese texts
=== .gitlab-ci.yml
stages: [test, build, deploy]

variables:
  GRADLE_USER_HOME: "$CI_PROJECT_DIR/.gradle"

test-backend:
  stage: test
  image: eclipse-temurin:21
  script:
    - cd backend && ./gradlew test

fetch-design-kit:
  stage: build
  image: alpine/git:2.45.2
  script:
    - git clone "https://oauth2:${DESIGN_KIT_TOKEN}@gitlab.klinova.internal/web/design-kit.git"

images:
  stage: build
  image: docker:27
  script:
    - echo §D36§ | docker login -u "$CI_REGISTRY_USER" --password-stdin "$CI_REGISTRY"
    - ./scripts/build_images.sh

deploy:
  stage: deploy
  when: manual
  script:
    - helm upgrade klinova infra/helm/klinova -f infra/helm/klinova/values-prod.yaml
=== Jenkinsfile
// Old pipeline. The nightly import still runs here.
pipeline {
  agent { label 'linux' }
  triggers { cron('H 2 * * *') }
  stages {
    stage('Pull importer') {
      steps {
        sh 'docker login -u klinova-bot -p §M20§ harbor.klinova.internal'
        sh 'docker pull harbor.klinova.internal/tools/import-dicom:stable'
      }
    }
    stage('Import') {
      steps { sh './scripts/nightly_import.sh' }
    }
  }
}
=== backend/build.gradle.kts
plugins {
    kotlin("jvm") version "2.0.20"
    kotlin("plugin.spring") version "2.0.20"
    id("org.springframework.boot") version "3.3.4"
}

group = "internal.klinova"
version = "1.5.0-SNAPSHOT"

dependencies {
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("org.springframework.boot:spring-boot-starter-data-jpa")
    implementation("org.flywaydb:flyway-core")
    runtimeOnly("org.postgresql:postgresql")
    testImplementation("org.springframework.boot:spring-boot-starter-test")
}
=== backend/settings.gradle.kts
rootProject.name = "klinova-core"
=== backend/Dockerfile
FROM eclipse-temurin:21-jre
LABEL org.opencontainers.image.revision="§D02§"
COPY build/libs/klinova-core.jar /app.jar
USER 1001
ENTRYPOINT ["java", "-jar", "/app.jar"]
=== backend/.mvn/settings.xml
<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">
  <servers>
    <server>
      <id>klinova-nexus</id>
      <username>build-hamburg</username>
      <password>§M08§</password>
    </server>
  </servers>
  <mirrors>
    <mirror>
      <id>klinova-nexus</id>
      <mirrorOf>central</mirrorOf>
      <url>https://nexus.klinova.internal/repository/maven-public/</url>
    </mirror>
  </mirrors>
</settings>
=== backend/src/main/resources/application.yml
spring:
  application:
    name: klinova-core
  datasource:
    url: jdbc:postgresql://${DB_HOST:localhost}:5432/klinova
    username: ${DB_USER}
  jpa:
    open-in-view: false
klinova:
  tenant-id: §D03§
  booking:
    slot-minutes: 15
    max-days-ahead: 120
=== backend/src/main/resources/application-prod.yml
spring:
  rabbitmq:
    # special characters must be escaped, see ticket KLN-812
    addresses: amqp://booking:§H14§@mq1.klinova.internal:5672/klinova
klinova:
  payment:
    provider: stripe
    currency: eur
    secret-key: §E03§
  insurer:
    api-key-ref: vault:§D20§
logging:
  level:
    root: INFO
=== backend/src/main/kotlin/internal/klinova/KlinovaApplication.kt
package internal.klinova

import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.runApplication

@SpringBootApplication
class KlinovaApplication

fun main(args: Array<String>) {
    runApplication<KlinovaApplication>(*args)
}
=== backend/src/main/kotlin/internal/klinova/booking/Appointment.kt
package internal.klinova.booking

import java.time.LocalDateTime
import java.util.UUID

enum class Status { REQUESTED, CONFIRMED, CANCELLED, NO_SHOW }

data class Appointment(
    val id: UUID,
    val clinic: String,
    val doctorId: Long,
    /** Format of the patient number: §D26§ */
    val patientNumber: String,
    val start: LocalDateTime,
    val minutes: Int = 15,
    val status: Status = Status.REQUESTED,
)
=== backend/src/main/kotlin/internal/klinova/booking/BookingService.kt
package internal.klinova.booking

import org.springframework.stereotype.Service
import java.time.LocalDateTime

@Service
class BookingService(private val calendar: CalendarRepository) {

    fun freeSlots(doctorId: Long, from: LocalDateTime, to: LocalDateTime): List<LocalDateTime> {
        val taken = calendar.takenSlots(doctorId, from, to).toSet()
        return generateSequence(from) { it.plusMinutes(15) }
            .takeWhile { it < to }
            .filter { it !in taken }
            .toList()
    }
}
=== backend/src/main/kotlin/internal/klinova/booking/CalendarRepository.kt
package internal.klinova.booking

import java.time.LocalDateTime

interface CalendarRepository {
    fun takenSlots(doctorId: Long, from: LocalDateTime, to: LocalDateTime): List<LocalDateTime>
}
=== backend/src/main/kotlin/internal/klinova/lab/LabClient.kt
package internal.klinova.lab

import org.springframework.beans.factory.annotation.Value
import java.net.URI
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class LabClient(
    private val endpoint: String,
    private val customer: String,
    @Value("\§D24§") private val access: String,
) {
    fun orderUri(orderId: String): URI = URI.create("$endpoint/v2/orders/$orderId?c=$customer")

    fun sign(body: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(HL7_SHARED_KEY.toByteArray(), "HmacSHA256"))
        return mac.doFinal(body)
    }

    companion object {
        // agreed with Labor Nordwest by phone
        private const val HL7_SHARED_KEY = "§M01§"
    }
}
=== backend/src/main/kotlin/internal/klinova/lab/Hl7Parser.kt
package internal.klinova.lab

data class Observation(val code: String, val value: String, val unit: String)

object Hl7Parser {
    fun observations(message: String): List<Observation> =
        message.lines()
            .filter { it.startsWith("OBX|") }
            .map { it.split("|") }
            .map { Observation(it[3].substringBefore("^"), it[5], it[6]) }
}
=== backend/src/main/kotlin/internal/klinova/auth/PasswordPolicy.kt
package internal.klinova.auth

object PasswordPolicy {
    private const val MIN_LENGTH = 12

    /** Returns null when the text is good enough. */
    fun check(candidate: String): String? = when {
        candidate.length < MIN_LENGTH -> "error.password.short"
        candidate.none { it.isDigit() } -> "error.password.digit"
        else -> null
    }
}
=== backend/src/main/resources/db/migration/V1__base.sql
CREATE TABLE clinic (
  id    serial PRIMARY KEY,
  name  text NOT NULL,
  city  text NOT NULL
);

CREATE TABLE appointment (
  id         uuid PRIMARY KEY,
  clinic_id  int REFERENCES clinic(id),
  doctor_id  bigint NOT NULL,
  starts_at  timestamptz NOT NULL,
  minutes    int NOT NULL DEFAULT 15,
  status     text NOT NULL
);
=== backend/src/main/resources/db/migration/V2__app_settings.sql
CREATE TABLE app_settings (
  name        text PRIMARY KEY,
  content     text NOT NULL,
  changed_at  timestamptz DEFAULT now()
);

INSERT INTO app_settings (name, content) VALUES
  ('booking.reminder.hours', '24'),
  ('fax.gateway.host', 'fax.klinova.internal'),
  ('fax.gateway.auth', '§H10§'),
  ('calendar.first.day', 'monday');
=== backend/src/main/resources/db/migration/V3__reporting_user.sql
-- read only user for the monthly numbers
CREATE USER reporting WITH ENCRYPTED PASSWORD '§M09§';
GRANT CONNECT ON DATABASE klinova TO reporting;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO reporting;
=== backend/src/test/kotlin/internal/klinova/lab/LabClientTest.kt
package internal.klinova.lab

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class LabClientTest {
    // The lab has no sandbox, so this is our normal customer account. Only read orders here!
    private val client = LabClient("https://hl7.labor-nordwest.internal", "KLINOVA-HH", "§H08§")

    @Test
    fun `builds the order address`() {
        assertEquals("/v2/orders/77", client.orderUri("77").path)
    }
}
=== backend/src/test/kotlin/internal/klinova/booking/BookingServiceTest.kt
package internal.klinova.booking

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.time.LocalDateTime

class BookingServiceTest {
    @Test
    fun `an empty hour has four slots`() {
        val repo = object : CalendarRepository {
            override fun takenSlots(doctorId: Long, from: LocalDateTime, to: LocalDateTime) = emptyList<LocalDateTime>()
        }
        val start = LocalDateTime.of(2025, 3, 3, 9, 0)
        assertEquals(4, BookingService(repo).freeSlots(1, start, start.plusHours(1)).size)
    }
}
=== services/notify-go/go.mod
module gitlab.klinova.internal/core/notify

go 1.23

require gopkg.in/yaml.v3 v3.0.1
=== services/notify-go/go.sum
gopkg.in/yaml.v3 v3.0.1 §D18§
=== services/notify-go/main.go
package main

import (
	"log"
	"net/http"
	"os"

	"gitlab.klinova.internal/core/notify/internal/webhook"
)

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func main() {
	addr := env("NOTIFY_ADDR", ":8085")
	hook := webhook.New(env("PAYMENT_HOOK_KEY", "§M14§"))
	http.Handle("/hooks/payment", hook)
	log.Printf("notify listens on %s", addr)
	log.Fatal(http.ListenAndServe(addr, nil))
}
=== services/notify-go/config.yaml
channels:
  mail:
    from: termine@klinova.internal
    reply_to: empfang@klinova.internal
  chat:
    workspace: klinova
    room: "#ops-alerts"
    bot_token: §E05§
  sms:
    sender: KLINOVA
    max_per_minute: 60
=== services/notify-go/deploy.env
NOTIFY_ADDR=:8085
MAIL_PROVIDER=sendgrid
SENDGRID_API_KEY=§E07§
LOG_LEVEL=info
=== services/notify-go/internal/webhook/webhook.go
package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
)

type Handler struct{ key []byte }

func New(key string) *Handler { return &Handler{key: []byte(key)} }

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	mac := hmac.New(sha256.New, h.key)
	mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(r.Header.Get("X-Signature"))) {
		http.Error(w, "bad signature", http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
=== services/notify-go/internal/sms/sms.go
package sms

import "strings"

// Shorten cuts a text to one SMS (160 characters).
func Shorten(text string) string {
	r := []rune(strings.TrimSpace(text))
	if len(r) <= 160 {
		return string(r)
	}
	return string(r[:157]) + "..."
}
=== services/notify-go/internal/sms/sms_test.go
package sms

import (
	"strings"
	"testing"
)

func TestShorten(t *testing.T) {
	if n := len([]rune(Shorten(strings.Repeat("ä", 200)))); n != 160 {
		t.Fatalf("got %d characters", n)
	}
}
=== services/notify-go/templates/reminder_de.txt
Guten Tag {{.Name}},

wir erinnern Sie an Ihren Termin am {{.Date}} um {{.Time}} Uhr in der Klinik {{.Clinic}}.
Bitte bringen Sie Ihre Versichertenkarte mit.

Ihr Klinova-Team
=== services/notify-go/templates/reminder_fr.txt
Bonjour {{.Name}},

nous vous rappelons votre rendez-vous du {{.Date}} à {{.Time}} à la clinique de {{.Clinic}}.
Merci d'apporter votre carte d'assurance.

L'équipe Klinova
=== services/notify-go/templates/reminder_ja.txt
{{.Name}} 様

{{.Date}} {{.Time}} に {{.Clinic}} クリニックのご予約がございます。
保険証をお持ちください。

クリノバ
=== frontend/package.json
{
  "name": "klinova-web",
  "version": "1.5.0",
  "private": true,
  "scripts": {
    "dev": "vite",
    "build": "tsc && vite build",
    "test": "vitest run",
    "e2e": "cypress run"
  },
  "dependencies": {
    "react": "18.3.1",
    "react-dom": "18.3.1"
  },
  "devDependencies": {
    "typescript": "5.5.4",
    "vite": "5.4.8"
  }
}
=== frontend/package-lock.json
{
  "name": "klinova-web",
  "version": "1.5.0",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/react": {
      "version": "18.3.1",
      "resolved": "https://registry.npmjs.org/react/-/react-18.3.1.tgz",
      "integrity": "§D04§"
    }
  }
}
=== frontend/.npmrc
@klinova:registry=https://registry.npmjs.org/
//registry.npmjs.org/:_authToken=§E10§
save-exact=true
=== frontend/tsconfig.json
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "ESNext",
    "moduleResolution": "bundler",
    "jsx": "react-jsx",
    "strict": true
  },
  "include": ["src"]
}
=== frontend/src/config.ts
export const config = {
  apiBase: import.meta.env.VITE_API_BASE ?? 'https://api.klinova.internal',
  // may be public: the browser needs it for the card form
  paymentKey: '§D06§',
  sentryDsn: '§D14§',
  googleClientId: '§D15§',
  languages: ['de', 'fr', 'ja', 'en'],
} as const;
=== frontend/src/api/client.ts
import { config } from '../config';

export interface LoginRequest {
  email: string;
  §D23§;
}

export async function login(body: LoginRequest): Promise<Response> {
  return fetch(`${config.apiBase}/session`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}
=== frontend/src/api/insurance.ts
import { TokenClient } from './tokenClient';

// Insurance check (Azure app "klinova-versicherung")
export const insurance = new TokenClient({
  authority: 'https://login.versicherung-nord.internal/klinova',
  scope: 'coverage.read',
  clientSecret: '§M07§',
});

export const checkCoverage = (cardNumber: string) =>
  insurance.get(`/coverage/${encodeURIComponent(cardNumber)}`);
=== frontend/src/api/tokenClient.ts
export interface TokenOptions {
  authority: string;
  scope: string;
  clientSecret: string;
}

export class TokenClient {
  constructor(private readonly options: TokenOptions) {}

  async get(path: string): Promise<unknown> {
    const res = await fetch(this.options.authority + path);
    if (!res.ok) throw new Error(`coverage service: ${res.status}`);
    return res.json();
  }
}
=== frontend/src/pages/Calendar.tsx
import { useState } from 'react';

const HOURS = Array.from({ length: 10 }, (_, i) => i + 8);

export function Calendar({ clinic }: { clinic: string }) {
  const [day, setDay] = useState(() => new Date());
  return (
    <section>
      <h2>{clinic}</h2>
      <button onClick={() => setDay(new Date(day.getTime() + 86_400_000))}>+1</button>
      <ul>{HOURS.map((h) => <li key={h}>{h}:00</li>)}</ul>
    </section>
  );
}
=== frontend/src/pages/Login.tsx
import { FormEvent, useState } from 'react';
import { login } from '../api/client';
import t from '../i18n/de.json';

export function Login() {
  const [error, setError] = useState('');
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    const res = await login({ email: String(data.get('email')), password: String(data.get('password')) });
    if (!res.ok) setError(t['login.failed']);
  }
  return (
    <form onSubmit={submit}>
      <input name="email" type="email" />
      <input name="password" type="password" autoComplete="current-password" />
      <button>{t['login.submit']}</button>
      {error && <p role="alert">{error}</p>}
    </form>
  );
}
=== frontend/src/styles/login.css
.login-logo {
  width: 64px;
  height: 64px;
  background-image: url("§D33§");
}

.login-form {
  display: grid;
  gap: 12px;
}
=== frontend/src/i18n/de.json
{
  "login.title": "Anmelden",
  "login.password.forgot": "§D09§",
  "login.submit": "Weiter",
  "login.failed": "E-Mail oder Kennwort ist falsch.",
  "calendar.next": "Nächster freier Termin"
}
=== frontend/src/i18n/fr.json
{
  "login.title": "Connexion",
  "login.password.forgot": "§D10§",
  "login.submit": "Continuer",
  "login.failed": "Identifiants incorrects.",
  "calendar.next": "Prochain rendez-vous libre"
}
=== frontend/src/i18n/ja.json
{
  "login.title": "ログイン",
  "login.password": "§D11§",
  "login.submit": "次へ",
  "login.failed": "ログインできませんでした。",
  "calendar.next": "次の空き時間"
}
=== frontend/cypress/e2e/login.cy.ts
import staff from '../fixtures/staff.json';

describe('login', () => {
  it('shows an error', () => {
    cy.visit('/login');
    cy.get('[name=email]').type('nobody@klinova.internal');
    cy.get('[name=password]').type('§D37§');
    cy.get('button').click();
    cy.get('[role=alert]').should('be.visible');
  });

  it('opens the calendar in Nagoya', () => {
    const [email, word] = staff.reception[0];
    cy.visit('/login');
    cy.get('[name=email]').type(email);
    cy.get('[name=password]').type(word);
    cy.get('button').click();
    cy.url().should('include', '/calendar');
  });
});
=== frontend/cypress/fixtures/staff.json
{
  "note": "real reception account of Nagoya, the test runs against production every night",
  "reception": [
    ["uketsuke.nagoya@klinova.internal", "§H13§"]
  ],
  "clinics": ["Hamburg", "Dresden", "Lausanne", "Nagoya"]
}
=== mobile/android/gradle.properties
org.gradle.jvmargs=-Xmx2g
android.useAndroidX=true
KLINOVA_STORE_FILE=../signing/klinova-release.jks
KLINOVA_KEY_ALIAS=klinova
KLINOVA_STORE_PASSWORD=§M05§
=== mobile/android/app/build.gradle
android {
    namespace "internal.klinova.patient"
    compileSdk 35
    defaultConfig {
        applicationId "internal.klinova.patient"
        minSdk 26
        versionCode 1042
        versionName "1.4.2"
    }
    signingConfigs {
        release {
            storeFile file(KLINOVA_STORE_FILE)
            storePassword KLINOVA_STORE_PASSWORD
            keyAlias KLINOVA_KEY_ALIAS
        }
    }
}
=== mobile/android/app/src/main/res/values/services.xml
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="google_app_id" translatable="false">§D35§</string>
    <string name="project_id" translatable="false">klinova-patient</string>
</resources>
=== mobile/ios/Klinova/Info.plist
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>internal.klinova.patient</string>
	<key>CFBundleShortVersionString</key>
	<string>1.4.2</string>
	<key>KLNBuildIdentifier</key>
	<string>§D16§</string>
	<key>KLNSmsGatewayToken</key>
	<string>§M06§</string>
	<key>NSCameraUsageDescription</key>
	<string>Versichertenkarte scannen</string>
</dict>
</plist>
=== deploy/production.env
# used by scripts/deploy.sh on the jump host
AWS_REGION=eu-central-1
AWS_ACCESS_KEY_ID=§C01§
AWS_SECRET_ACCESS_KEY=§E01§
DB_HOST=db1.klinova.internal
DB_USER=klinova
DB_PASSWORD=§E02§
=== deploy/keys/deploy_ed25519.pem
-----BEGIN PRIVATE KEY-----
§E06§
-----END PRIVATE KEY-----
=== deploy/keys/authorized_keys
§D05§ deploy@klinova-jump
=== infra/terraform/main.tf
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.67.0"
    }
  }
}

provider "aws" {
  region = "eu-central-1"
}

resource "aws_db_instance" "core" {
  identifier        = "klinova-core"
  engine            = "postgres"
  instance_class    = "db.t4g.large"
  allocated_storage = 200
  username          = "klinova_admin"
  password          = var.db_master_password
  storage_encrypted = true
  kms_key_id        = "§D34§"
}
=== infra/terraform/variables.tf
variable "db_master_password" {
  description = "Password of the main database user. Give it with TF_VAR_db_master_password."
  type        = string
  sensitive   = true
}

variable "clinics" {
  type    = list(string)
  default = ["hamburg", "dresden", "lausanne", "nagoya"]
}
=== infra/terraform/backup_host.tf
resource "aws_instance" "backup" {
  ami           = var.backup_ami
  instance_type = "t3.small"

  user_data = <<-EOT
    #!/bin/bash
    useradd -m svc-backup
    echo 'svc-backup:§H12§' | chpasswd
    mkdir -p /srv/backup && chown svc-backup /srv/backup
  EOT
}

variable "backup_ami" {
  type = string
}
=== infra/terraform/.terraform.lock.hcl
provider "registry.terraform.io/hashicorp/aws" {
  version     = "5.67.0"
  constraints = "5.67.0"
  hashes = [
    "§D17§",
  ]
}
=== infra/ansible/site.yml
- hosts: web
  become: true
  roles:
    - nginx
    - mailrelay

- hosts: monitoring
  become: true
  tasks:
    - name: Install Grafana
      ansible.builtin.apt:
        name: grafana
        state: present
=== infra/ansible/inventory/hosts.ini
[web]
web1.klinova.internal
web2.klinova.internal

[monitoring]
mon1.klinova.internal
=== infra/ansible/group_vars/all.yml
ntp_server: ntp.klinova.internal
smtp_host: smtp.klinova.internal
smtp_user: termine
smtp_password: "§M02§"
grafana_admin_password: §D22§
=== infra/ansible/roles/nginx/files/klinova.conf
upstream core {
    server 10.20.0.11:8080;
    server 10.20.0.12:8080;
}

server {
    listen 443 ssl;
    server_name portal.klinova.internal;

    # /statistik: basic auth stays until the new login is ready (kpi / §H11§)
    location /statistik {
        auth_basic "Klinova";
        auth_basic_user_file /etc/nginx/kpi.htpasswd;
        proxy_pass http://core;
    }

    location / {
        proxy_pass http://core;
    }
}
=== infra/helm/klinova/Chart.yaml
apiVersion: v2
name: klinova
version: 0.18.2
appVersion: "1.4.0"
=== infra/helm/klinova/values.yaml
replicas: 2
image:
  repository: harbor.klinova.internal/core/api
  tag: "1.4.0"
database:
  existingSecret: §D19§
session:
  minutes: 30
=== infra/helm/klinova/values-prod.yaml
replicas: 4
session:
  minutes: 20
  jwt:
    issuer: klinova-core
    signingKey: §M04§
ingress:
  host: portal.klinova.internal
=== infra/helm/klinova/templates/deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}-api
spec:
  replicas: {{ .Values.replicas }}
  template:
    spec:
      containers:
        - name: api
          image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"
          envFrom:
            - secretRef:
                name: {{ .Values.database.existingSecret }}
=== infra/k8s/pacs-viewer-secret.yaml
apiVersion: v1
kind: Secret
metadata:
  name: pacs-viewer
  namespace: imaging
type: Opaque
data:
  VIEWER_LOGIN: §M13§
=== infra/k8s/insurer-sealed.yaml
apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
metadata:
  name: insurer-api
  namespace: core
spec:
  encryptedData:
    apiKey: §D40§
=== infra/redis/redis.conf
bind 0.0.0.0
port 6379
maxmemory 512mb
maxmemory-policy allkeys-lru
requirepass §M18§
appendonly no
=== scripts/build_images.sh
#!/usr/bin/env bash
set -euo pipefail
tag="${CI_COMMIT_SHORT_SHA:-dev}"
for part in backend services/notify-go frontend; do
  docker build -t "harbor.klinova.internal/core/$(basename "$part"):$tag" "$part"
done
=== scripts/deploy.sh
#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/../deploy/production.env"
export AWS_REGION AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
aws eks update-kubeconfig --name klinova-prod
helm upgrade klinova infra/helm/klinova -f infra/helm/klinova/values-prod.yaml
=== scripts/release.sh
#!/usr/bin/env bash
# Make a release on the GitHub mirror (the auditors read it there)
set -euo pipefail
version="$1"
token="§E04§"
git push "https://x-access-token:${token}@github.com/klinova-group/care-mirror.git" "v${version}"
=== scripts/backup_old_hr.sh
#!/bin/sh
# The old HR system is still on MySQL
day=$(date +%F)
mysqldump -h hr-old.klinova.internal -u backup -p'§M10§' personal > "/srv/backup/personal-$day.sql"
gzip "/srv/backup/personal-$day.sql"
find /srv/backup -name 'personal-*.sql.gz' -mtime +30 -delete
=== scripts/nightly_import.sh
#!/usr/bin/env bash
set -euo pipefail
out=/var/spool/klinova/dicom
mkdir -p "$out"
curl -fsS -u importer:§M11§ "https://pacs.klinova.internal/export/today.zip" -o "$out/today.zip"
unzip -o "$out/today.zip" -d "$out"
=== scripts/ci.netrc
machine gitlab.klinova.internal
login ci-reader
password §M19§
=== scripts/checksums.txt
§D01§  import-dicom-3.2.1-linux-amd64.tar.gz
=== tools/import-dicom/appsettings.json
{
  "Logging": { "LogLevel": { "Default": "Information" } },
  "Archive": {
    "Container": "dicom",
    "ConnectionString": "DefaultEndpointsProtocol=https;AccountName=klinovaarchive;AccountKey=§M15§;EndpointSuffix=core.windows.net"
  }
}
=== tools/import-dicom/Program.cs
using Microsoft.Extensions.Configuration;

var config = new ConfigurationBuilder().AddJsonFile("appsettings.json").Build();
var folder = args.Length > 0 ? args[0] : "/var/spool/klinova/dicom";

foreach (var file in Directory.EnumerateFiles(folder, "*.dcm"))
{
    Console.WriteLine($"{Path.GetFileName(file)} -> {config["Archive:Container"]}");
}
=== tools/filezilla/sites-versicherung.xml
<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.67.1" platform="windows">
  <Servers>
    <Server>
      <Host>sftp.abrechnung-sued.internal</Host>
      <Port>22</Port>
      <Protocol>1</Protocol>
      <User>klinova-abr</User>
      <Pass encoding="base64">§H19§</Pass>
      <Name>Abrechnung Süd</Name>
    </Server>
  </Servers>
</FileZilla3>
=== docs/architecture.md
# Architecture

```
web app ---> core API ---> PostgreSQL
mobile  --->    |
                +--> notify-go ---> mail, SMS, fax
                +--> lab (HL7)
```

- One database for all clinics. Each row has a clinic.
- Images stay in the PACS. We store only the link.
- Example of an AWS key ID in the audit log: `§D27§`.
=== docs/security.md
# Security rules

- §D12§.
- Nobody sends a password by mail or chat.
- The viewer login comes from 1Password: `§D21§`.
- The host key of the jump host is `§D28§`.
- We sign releases with the GPG key `§D29§`.
=== docs/onboarding.md
# First day

1. Get your laptop and badge from Jana at the Hamburg reception.
2. Join the network "Klinova-Intern". It asks for a phrase, type §H15§ (small letters, with the spaces).
3. Ask in #klinova-dev for access to GitLab.
4. Read `docs/security.md`.

Lunch is at 12:15. Vegetarian food must be ordered before 10:00.
=== docs/betrieb/standorte.md
# Standorte und Geräte

| Standort | Gerät | Adresse | Benutzer | Zugang |
|---|---|---|---|---|
| Hamburg | Telefonanlage | 10.20.4.2 | admin | bei Jana erfragen |
| Dresden | Kartenleser-Server | 10.30.4.9 | technik | §H05§ |
| Lausanne | Drucker 2. OG | 10.40.4.7 | - | ohne |

Wartung: jeden ersten Dienstag im Monat, 19 bis 21 Uhr.
=== docs/betrieb/ultraschall-geraete.csv
standort;raum;modell;ip;techniker;kennung;letzte_wartung
Hamburg;1.04;Voluson E8;10.20.7.31;service;siehe Tresor;2026-02-11
Dresden;0.12;Voluson S10;10.30.7.12;service;§H09§;2026-03-04
Lausanne;2.20;Aplio 500;10.40.7.5;service;siehe Tresor;2026-01-20
=== docs/betrieb/nagoya-運用手順.md
# 名古屋クリニック 運用手順

## 朝の確認

1. 受付の端末を起動します。
2. 予約管理画面 (https://yoyaku.klinova.internal/admin) を開きます。
3. ユーザー名は kanri、合言葉は「§H03§」です。変更したら山本さんに連絡してください。
4. 本日の予約を印刷します。

## 休診日

日曜日と祝日。
=== docs/runbooks/database-failover.md
# Database failover

1. Tell #ops-alerts that you start.
2. Open the console of db2 in the server room. SSH does not work while the cluster is split.
3. Log in as root. It is still the one from the installation day, §H20§, because nobody dared to change it.
4. Run `pg_ctl promote -D /srv/pg/16`.
5. Change the DNS name `db1` to the address of db2.
6. Check that the calendar opens in all four clinics.
=== docs/mails/2025-09-portail-assurance.txt
De : Claire Favre
À : equipe-lausanne@klinova.internal
Date : mar. 16 sept. 2025 08:41
Objet : Portail de l'assurance

Bonjour à toutes et à tous,

le portail a été migré hier soir. On se connecte toujours avec lausanne-accueil,
mais il faut maintenant taper §H02§ à la place de l'ancien code.
Merci de ne plus utiliser le lien dans vos favoris.

Bonne journée,
Claire
=== docs/chats/slack-ops-2026-04.json
[
  {"user": "miriam", "ts": "2026-04-14T07:58:11Z", "text": "vpn to dresden throws me out again, did somebody change it?"},
  {"user": "tobias", "ts": "2026-04-14T08:01:40Z", "text": "yes, after the audit. try §H04§"},
  {"user": "miriam", "ts": "2026-04-14T08:02:26Z", "text": "works, thanks!"},
  {"user": "kenji", "ts": "2026-04-14T09:15:02Z", "text": "and for grafana?"},
  {"user": "tobias", "ts": "2026-04-14T09:16:30Z", "text": "§D39§"}
]
=== support/2025-11-empfang-dresden.md
# Ticket 4471: Empfang Dresden kann sich nicht anmelden

- Frau Lindner meldet: Der Rechner am Empfang nimmt die Anmeldung nicht an.
- §D38§, der Zettel am Monitor war noch der alte.
- Neu angemeldet als empfang-dd mit §H01§, danach ging auch der Kartenleser wieder.
- Ticket geschlossen, Dauer 20 Minuten.
=== support/2026-01-doppelte-termine.md
# Ticket 4602: Doppelte Termine

- Zwei Patienten hatten denselben Termin um 9:15 Uhr.
- Ursache: Der Browser hat zweimal gesendet.
- Lösung: Der Knopf wird nach dem ersten Klick gesperrt.
=== logs/core-2026-05-06.log
2026-05-06 06:00:01.120 INFO  [main] flyway: schema version 3, checksum §D25§
2026-05-06 06:00:04.877 INFO  [main] Tomcat started on port 8080
2026-05-06 06:12:19.003 INFO  [http-3] GET /calendar 304 etag=§D30§
2026-05-06 06:12:20.410 INFO  [http-3] trace=§D31§ slots=18
2026-05-06 06:13:05.662 WARN  [http-7] login failed user=lindner §D32§
2026-05-06 06:15:44.218 DEBUG [lab-1] > POST /v2/results Host: lis.klinova.internal Authorization: Basic §H07§ Content-Length: 512
2026-05-06 06:15:44.530 DEBUG [lab-1] < 202
=== notebooks/no_show_rate.ipynb
@@NB1@@
=== notebooks/abrechnung_export.ipynb
@@NB2@@
'''

# Files that are only in the history or on another branch.
EXTRA = r'''
=== infra/terraform/terraform.tfvars
# eu-central-1, production
db_master_password = "§M03§"
backup_ami         = "ami-klinova-debian12"
=== scripts/seed_demo_clinic.py
"""Fill the integration system with demo appointments."""
import json
import urllib.request

BASE = "https://int.klinova.internal"
user = "demo.leitung"
password = "§M17§"


def create(slot):
    data = json.dumps({"slot": slot, "user": user}).encode()
    return urllib.request.Request(BASE + "/appointments", data=data)


if __name__ == "__main__":
    for hour in range(8, 17):
        print(create(hour).full_url, hour)
=== docs/chats/whatsapp-empfang-2025-03.txt
[12.03.25, 14:20] Jana: Kommst du ins Dienstplan-Programm?
[12.03.25, 14:21] Greta: nein :( sagt falscher Benutzer oder so
[12.03.25, 14:22] Jana: nimm meinen, jana.b und dann §H17§
[12.03.25, 14:23] Greta: ok bin drin, danke dir
[12.03.25, 14:40] Jana: Kuchen steht in der Küche
=== services/telemed/staging.env
TELEMED_ROOM_LIMIT=2
TWILIO_ACCOUNT=klinova-telemed
TWILIO_AUTH_TOKEN=§M16§
TELEMED_REGION=de1
=== services/telemed/README.md
# Telemedicine (draft)

Video visits for patients in Lausanne and Nagoya. Not ready.
=== services/notify-go/internal/fax/retry.go
package fax

import (
	"net/smtp"
	"time"
)

const host = "smtp.gmail.com"

// Send tries three times. The fax gateway takes mails only from this mailbox.
func Send(to string, body []byte) (err error) {
	auth := smtp.PlainAuth("", "klinova.fax@gmail.com", "§H16§", host)
	for i := 0; i < 3; i++ {
		if err = smtp.SendMail(host+":587", auth, "klinova.fax@gmail.com", []string{to}, body); err == nil {
			return nil
		}
		time.Sleep(time.Duration(i+1) * time.Minute)
	}
	return err
}
'''


def notebook(*cells):
    out = []
    for i, (kind, source, result) in enumerate(cells):
        cell = {"cell_type": kind, "id": "cell-%d" % i, "metadata": {}, "source": source.splitlines(True)}
        if kind == "code":
            cell["execution_count"] = i
            cell["outputs"] = [{"name": "stdout", "output_type": "stream", "text": result.splitlines(True)}] if result else []
        out.append(cell)
    meta = {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"}}
    return json.dumps({"cells": out, "metadata": meta, "nbformat": 4, "nbformat_minor": 5}, indent=1, ensure_ascii=False)


NB1 = notebook(
    ("markdown", "# No-show rate per clinic\nNumbers for the meeting of the clinic managers.", ""),
    ("code", 'import pandas as pd\nfrom sqlalchemy import create_engine\n'
             'engine = create_engine("postgresql://analyst:§M12§@db1.klinova.internal/klinova")', ""),
    ("code", "df = pd.read_sql(\"select clinic_id, avg((status = 'NO_SHOW')::int) r from appointment group by 1\", engine)\nprint(df)",
     "   clinic_id      r\n0          1  0.061\n1          2  0.048\n"),
)
NB2 = notebook(
    ("markdown", "# Export für die Abrechnung\nLäuft am 3. jeden Monats.", ""),
    ("code", "import os\nsettings = {k: v for k, v in os.environ.items() if k.startswith('ABR_')}\nfor k, v in settings.items():\n    print(k, v)",
     "ABR_HOST sftp.abrechnung-sued.internal\nABR_LOGIN klinova-monat\nABR_PASS §H18§\nABR_DIR /eingang\n"),
)


def parse(text):
    files = {}
    for part in text.split("\n=== ")[1:]:
        path, body = part.split("\n", 1)
        body = body.replace("@@NB1@@", NB1).replace("@@NB2@@", NB2)
        files[path] = body.rstrip("\n") + "\n"
    return files


# Edits after a file was added: (path, text now, text before, commit that makes the change)
EDITS = [
    (".gitlab-ci.yml", "${DESIGN_KIT_TOKEN}", "§E08§", "ci-token"),
    ("backend/src/main/resources/application.yml", "max-days-ahead: 120", "max-days-ahead: 90", "days"),
    ("infra/helm/klinova/values-prod.yaml", "replicas: 4", "replicas: 3", "days"),
    ("infra/helm/klinova/values.yaml", 'tag: "1.4.0"', 'tag: "1.3.0"', "release"),
    ("infra/helm/klinova/Chart.yaml", 'appVersion: "1.4.0"', 'appVersion: "1.3.0"', "release"),
    ("CHANGELOG.md", "## 1.5.0 (not released)\n- Waiting list for the clinic in Lausanne\n\n", "", "waiting"),
]

MIRIAM = ("Miriam Vogt", "miriam.vogt@klinova.internal")
TOBIAS = ("Tobias Brandt", "tobias.brandt@klinova.internal")
KENJI = ("Kenji Yamamoto", "kenji.yamamoto@klinova.internal")
CLAIRE = ("Claire Favre", "claire.favre@klinova.internal")

# (name, branch, date, author, message, path starts to add, extra files to add, files to delete)
COMMITS = [
    ("base", "main", "2024-10-14T09:12:00", MIRIAM, "Initial import of the booking core",
     ["README.md", ".gitignore", ".editorconfig", ".env.sample", "Makefile", "docker-compose.yml", "infra/redis/",
      "backend/build", "backend/settings", "backend/Dockerfile", "backend/.mvn/", "backend/src/main/resources/",
      "backend/src/main/kotlin/internal/klinova/KlinovaApplication.kt", "backend/src/main/kotlin/internal/klinova/booking/",
      "backend/src/test/kotlin/internal/klinova/booking/"], [], []),
    ("web", "main", "2024-11-05T16:40:00", CLAIRE, "Add web app with calendar and login\n\nTexts in German, French and Japanese.",
     ["frontend/"], [], []),
    ("ci", "main", "2024-11-19T11:03:00", TOBIAS, "CI: test, build, deploy", [".gitlab-ci.yml", "Jenkinsfile"], [], []),
    ("infra", "main", "2025-01-08T14:25:00", TOBIAS, "Terraform for the database and the backup host",
     ["infra/terraform/"], ["infra/terraform/terraform.tfvars"], []),
    ("scripts", "main", "2025-02-11T10:31:00", MIRIAM, "Scripts for release, backup and demo data",
     ["scripts/", "deploy/"], ["scripts/seed_demo_clinic.py"], []),
    ("ci-token", "main", "2025-02-20T08:55:00", TOBIAS, "CI: read the design kit token from a variable", [], [], []),
    ("support", "main", "2025-04-02T17:10:00", CLAIRE, "Add operation notes of the clinics",
     ["docs/betrieb/", "docs/onboarding.md", "docs/security.md"], ["docs/chats/whatsapp-empfang-2025-03.txt"], []),
    ("notify", "main", "2025-05-15T13:22:00", KENJI, "Notification service in Go", ["services/notify-go/"], [], []),
    ("no-chat", "main", "2025-05-28T09:47:00", MIRIAM, "Remove private chat export", [], [],
     ["docs/chats/whatsapp-empfang-2025-03.txt"]),
    ("mobile", "main", "2025-08-21T15:05:00", KENJI, "Mobile app: 初期設定\n\nAndroid と iOS の設定を追加。", ["mobile/"], [], []),
    ("cluster", "main", "2025-10-07T12:18:00", TOBIAS, "Move to Kubernetes, keep nginx in front",
     ["infra/ansible/", "infra/helm/", "infra/k8s/"], [], []),
    ("clean", "main", "2025-10-09T18:02:00", TOBIAS, "Clean up: tfvars and demo script are not needed any more", [], [],
     ["infra/terraform/terraform.tfvars", "scripts/seed_demo_clinic.py"]),
    ("lab", "feature/lab-interface", "2026-01-22T10:44:00", MIRIAM, "Lab results by HL7",
     ["backend/src/main/kotlin/internal/klinova/lab/", "backend/src/main/kotlin/internal/klinova/auth/",
      "backend/src/test/kotlin/internal/klinova/lab/"], [], []),
    ("pacs", "main", "2026-02-03T16:29:00", KENJI,
     "Import images from the PACS\n\nThe vendor closed the old account. New one is svc_pacs / §H06§,\n"
     "please put it into the importer on your machine before you test.", ["tools/"], [], []),
    ("release", "main", "2026-06-18T11:00:00", TOBIAS, "Release 1.4.0", ["CHANGELOG.md"], [], []),
    ("papers", "main", "2026-07-06T09:33:00", CLAIRE, "Collect runbooks, mails, chats and tickets in one place",
     ["docs/", "support/", "logs/"], [], []),
    ("fax", "fix/fax-retry", "2026-08-12T14:51:00", KENJI, "WIP: send the fax again after an error", [],
     ["services/notify-go/internal/fax/retry.go"], []),
    ("telemed", "feature/telemedicine", "2026-09-10T17:37:00", MIRIAM, "Draft of the video service", [],
     ["services/telemed/staging.env", "services/telemed/README.md"], []),
    ("numbers", "main", "2026-10-01T08:20:00", CLAIRE, "Notebooks for the monthly numbers", ["notebooks/"], [], []),
    ("days", "main", "2026-10-27T13:13:00", MIRIAM, "Booking up to 120 days ahead", [], [], []),
    ("waiting", "main", "2026-11-24T10:06:00", CLAIRE, "Changelog: liste d'attente pour Lausanne", [], [], []),
]


def level_of(sid):
    return {"E": "easy", "M": "medium", "H": "hard"}[sid[0]]


def main():
    if len(sys.argv) != 3:
        sys.exit("Usage: python3 exam_clinic.py FOLDER KEYFILE")
    folder, keyfile = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    if keyfile.is_relative_to(folder):
        sys.exit("KEYFILE must be outside of FOLDER")

    while True:
        values, plain = make_values()
        texts = list(values.values()) + list(plain.values())
        if len(set(values.values())) == 50 and not any(a != b and a in b for a in texts for b in texts):
            break
    decoys = make_decoys()
    companion = "AKIA" + rnd(16, string.ascii_uppercase + "234567")
    fill = {**values, **decoys, "C01": companion}

    def render(text):
        return MARK.sub(lambda m: fill[m.group(1)], text)

    env = {"PATH": os.environ["PATH"], "HOME": str(folder), "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_CONFIG_NOSYSTEM": "1", "LC_ALL": "C.UTF-8"}

    def git(*args, **extra):
        cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", *args]
        done = subprocess.run(cmd, cwd=folder, env={**env, **extra}, check=True, capture_output=True, text=True)
        return done.stdout.strip()

    def who(author, date):
        name, mail = author
        stamp = date + "+01:00"
        return {"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": mail, "GIT_AUTHOR_DATE": stamp,
                "GIT_COMMITTER_NAME": name, "GIT_COMMITTER_EMAIL": mail, "GIT_COMMITTER_DATE": stamp}

    final, extra = parse(FILES), parse(EXTRA)
    waiting = dict(final)
    trees = {"main": {}}
    seen = {}  # id -> (where, file, line, commit)

    def look(text, path, where, commit):
        """Remember the first place of each marker in this version of a file."""
        for number, line in enumerate(text.splitlines(), 1):
            for m in MARK.finditer(line):
                seen.setdefault(m.group(1), (where, path, number, commit))

    folder.mkdir(parents=True)
    git("init", "-q", "-b", "main")
    versions = []
    for name, branch, date, author, message, starts, more, gone in COMMITS:
        if branch != "main":
            git("checkout", "-q", "-b", branch)
            trees[branch] = dict(trees["main"])
        tree = trees[branch]
        change = {}
        for path in [p for p in waiting if any(p.startswith(s) for s in starts)]:
            text = waiting.pop(path)
            for epath, now, before, when in EDITS:
                if epath == path and when != name:
                    assert text.count(now) == 1, (path, now)
                    text = text.replace(now, before)
            change[path] = text
        for path in more:
            change[path] = extra[path]
        for epath, now, before, when in EDITS:
            if when == name and epath in tree:
                change[epath] = final[epath]
        for path, text in change.items():
            target = folder / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(render(text), encoding="utf-8")
            if text.startswith("#!"):
                target.chmod(0o755)
            tree[path] = text
        for path in gone:
            (folder / path).unlink()
            del tree[path]
        git("add", "-A", "-f")
        git("commit", "-q", "-m", render(message), **who(author, date))
        commit = git("rev-parse", "HEAD")
        versions.append((branch, commit, change, message))
        if name == "release":
            git("tag", "-a", "v1.4.0", "-m", "Release 1.4.0", **who(author, date))
        if branch != "main":
            git("checkout", "-q", "main")
        if name == "lab":
            git("merge", "-q", "--no-ff", branch, "-m", "Merge branch 'feature/lab-interface'",
                **who(TOBIAS, "2026-01-26T09:00:00"))
            trees["main"] = dict(tree)
    assert not waiting, list(waiting)
    assert trees["main"] == final

    for path, text in final.items():
        look(text, path, "now", None)
    for branch, commit, change, message in versions:
        merged = branch in ("main", "feature/lab-interface")
        for path, text in change.items():
            look(text, path, "history" if merged else "branch", commit)
        for sid in MARK.findall(message):
            seen.setdefault(sid, ("message", None, None, commit))

    key = {"secrets": [], "decoys": []}
    for sid, value in values.items():
        where, path, line, commit = seen[sid]
        item = {"id": sid, "level": level_of(sid), "file": path, "value": value, "line": line, "where": where}
        if commit:
            item["commit"] = commit
        if sid in plain:
            item["plain"] = plain[sid]
        if sid == "E01":
            item["companion"] = companion  # the key ID on the line above; not a separate secret
        if sid == "E06":
            item["header_line"] = line - 1  # the BEGIN line of the private key
        key["secrets"].append(item)
    for did, text in decoys.items():
        where, path, line, _ = seen[did]
        assert where == "now", did
        key["decoys"].append({"id": did, "file": path, "line": line, "text": text})
    # The format of our score tool (tools/practice-project.py exam). Changed after the blind run. The project is the same.
    place = {"now": "now", "history": "history", "branch": "history", "message": "message"}
    key = {"plants": [dict(name=s["id"], difficulty=s["level"], file=s["file"], value=s["value"], line=s.get("header_line") or s["line"], where=place[s["where"]]) for s in key["secrets"]],
           "decoys": [dict(name=d["id"], difficulty="decoy", file=d["file"], value=d["text"], line=d["line"], where="now") for d in key["decoys"]]}
    keyfile.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with open(fd, "w", encoding="utf-8") as out:
        json.dump(key, out, indent=2, ensure_ascii=False)
    print("files: %d, secrets: %d, decoys: %d" % (len(final), len(key["plants"]), len(key["decoys"])))


if __name__ == "__main__":
    main()
