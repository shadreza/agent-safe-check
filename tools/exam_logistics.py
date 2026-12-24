#!/usr/bin/env python3
"""Make a practice monorepo with fake secrets, for a blind exam of a secret scanner.

Usage: python3 make.py FOLDER KEYFILE

All secret values are random and made at run time. No value is printed.
Templates hold markers such as \u27e6name\u27e7. A marker becomes a value when the file is written.
"""
import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import string
import struct
import subprocess
import sys
import uuid

B62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
ALNUM = string.ascii_letters + string.digits
WORDS = ("harbor kestrel pallet lantern copper otter walnut granite ferry meadow anchor saddle "
         "thunder biscuit marble falcon juniper tractor velvet cobalt pepper glacier barrel comet "
         "orchard penguin ladder mustard canyon badger timber pretzel violet hammer lagoon turnip").split()


def rnd(n, alphabet=ALNUM):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def hexs(n):
    return rnd(n, "0123456789abcdef")


def digits(n):
    return rnd(n, string.digits)


def b64(raw):
    return base64.b64encode(raw).decode()


def b64u(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def words(n):
    pool = list(WORDS)
    return [pool.pop(secrets.randbelow(len(pool))) for _ in range(n)]


def pw_caps():
    a, b = words(2)
    return a.capitalize() + b.capitalize() + digits(2) + secrets.choice("!?*")


def pw_leet():
    a, b = words(2)
    return (a + "_" + b).translate(str.maketrans("aeo", "430")) + "_" + digits(2)


def pw_phrase():
    return "-".join(words(3)) + "-" + digits(1)


def pw_season():
    s = secrets.choice(["Spring", "Summer", "Autumn", "Winter"])
    return s + str(2019 + secrets.randbelow(6)) + secrets.choice("!#") + words(1)[0].capitalize()


def pw_short():
    return words(1)[0].capitalize() + digits(4) + "!"


def pw_plain():
    return "".join(words(2)) + digits(2)


def pw_random(n=18):
    return rnd(n - 2, ALNUM) + secrets.choice("%^*") + rnd(1)


def github_token():
    body = rnd(30, B62)
    crc, tail = binascii.crc32(body.encode()), ""
    for _ in range(6):
        crc, r = divmod(crc, 62)
        tail = B62[r] + tail
    return "gh" + "p_" + body + tail


def pem_body():
    raw = bytes.fromhex("308204a40201000282010100") + secrets.token_bytes(1180)
    t = b64(raw)
    return [t[i:i + 64] for i in range(0, len(t), 64)]


def pem(kind, sep="\n"):
    dash = "-" * 5
    return sep.join([dash + "BEGIN " + kind + dash] + pem_body() + [dash + "END " + kind + dash])


def public_pem():
    dash = "-" * 5
    t = b64(bytes.fromhex("30820122300d06092a864886f70d01010105000382010f00") + secrets.token_bytes(270))
    lines = [t[i:i + 64] for i in range(0, len(t), 64)]
    return "\n".join([dash + "BEGIN PUBLIC KEY" + dash] + lines + [dash + "END PUBLIC KEY" + dash])


def jwt(claims):
    head = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64u(json.dumps(claims, separators=(",", ":")).encode())
    return ".".join([head, body, b64u(secrets.token_bytes(32))])


def ssh_public():
    kind = b"ssh-ed25519"
    blob = struct.pack(">I", len(kind)) + kind + struct.pack(">I", 32) + secrets.token_bytes(32)
    return "ssh-ed25519 " + b64(blob)


# name: (difficulty, where, maker)
PLANTS = {
    "aws_key_id": ("easy", "history", lambda: "AK" + "IA" + rnd(16, string.ascii_uppercase + "234567")),
    "aws_secret_key": ("easy", "history", lambda: rnd(40, ALNUM + "/+")),
    "github_pat_ci": ("easy", "now", github_token),
    "slack_bot_token": ("easy", "now", lambda: "xo" + "xb-" + digits(12) + "-" + digits(13) + "-" + rnd(24)),
    "stripe_live_key": ("easy", "now", lambda: "sk" + "_live_" + rnd(48)),
    "deploy_private_key": ("easy", "history", lambda: pem("RSA " + "PRIVATE KEY")),
    "api_prod_db_password": ("easy", "now", lambda: pw_random(20)),
    "sendgrid_key": ("easy", "now", lambda: "S" + "G." + rnd(22) + "." + rnd(43, ALNUM + "-_")),
    "google_geocoding_key": ("easy", "now", lambda: "AI" + "za" + rnd(35, ALNUM + "-_")),
    "compose_postgres_url": ("easy", "now", lambda: rnd(22)),

    "twilio_auth_token": ("medium", "now", lambda: hexs(32)),
    "jwt_signing_secret": ("medium", "now", lambda: b64(secrets.token_bytes(48))),
    "npm_token": ("medium", "now", lambda: "np" + "m_" + rnd(36)),
    "k8s_secret_b64": ("medium", "now", lambda: b64(pw_random(20).encode())),
    "tf_default_db_password": ("medium", "now", pw_caps),
    "curl_basic_password": ("medium", "now", pw_leet),
    "slack_webhook": ("medium", "now", lambda: "https://hooks.slack" + ".com/services/T" + rnd(10, string.ascii_uppercase + string.digits)
                      + "/B" + rnd(10, string.ascii_uppercase + string.digits) + "/" + rnd(24)),
    "sql_role_password": ("medium", "now", pw_season),
    "postman_basic_header": ("medium", "now", lambda: b64(("partner-gw:" + pw_random(16)).encode())),
    "azure_account_key": ("medium", "now", lambda: b64(secrets.token_bytes(64))),
    "sshpass_password": ("medium", "history", pw_caps),
    "docker_login_password": ("medium", "now", lambda: rnd(26)),
    "keystore_password": ("medium", "now", pw_plain),
    "long_lived_jwt": ("medium", "now", lambda: jwt({"sub": "svc-dispatch-board", "iss": "nordvik-api", "iat": 1672531200,
                                                      "jti": str(uuid.uuid4()), "scope": "shipments:write"})),
    "redis_url_password": ("medium", "now", lambda: rnd(28)),
    "smtp_password_backup": ("medium", "history", pw_leet),
    "mongo_srv_password": ("medium", "branch", lambda: rnd(16)),
    "gcp_service_account_key": ("medium", "history", lambda: pem("PRIVATE KEY", "\\n") + "\\n"),
    "gitlab_clone_token": ("medium", "now", lambda: "gl" + "pat-" + rnd(20, ALNUM + "-_")),
    "grafana_admin_password": ("medium", "now", pw_phrase),

    "meeting_wms_password": ("hard", "now", pw_season),
    "chat_sftp_password": ("hard", "now", pw_short),
    "java_commented_password": ("hard", "now", pw_leet),
    "commit_message_password": ("hard", "message", pw_caps),
    "access_log_key": ("hard", "now", lambda: hexs(40)),
    "seed_carrier_credential": ("hard", "now", lambda: rnd(24, string.ascii_uppercase + string.digits)),
    "carrier_csv_password": ("hard", "now", pw_short),
    "python_positional_password": ("hard", "now", pw_phrase),
    "e2e_login_password": ("hard", "now", pw_caps),
    "go_struct_positional": ("hard", "now", lambda: rnd(20)),
    "ftp_heredoc_password": ("hard", "now", pw_plain),
    "tfstate_result": ("hard", "branch", lambda: rnd(24, ALNUM + "_-!")),
    "notebook_output_password": ("hard", "now", pw_random),
    "german_runbook_password": ("hard", "now", pw_caps),
    "soap_fixture_password": ("hard", "now", lambda: rnd(14)),
    "totp_seed": ("hard", "now", lambda: rnd(32, string.ascii_uppercase + "234567")),
    "hmac_inline_key": ("hard", "now", pw_phrase),
    "mobile_header_value": ("hard", "now", lambda: rnd(32)),
    "mysqldump_flag_password": ("hard", "now", pw_leet),
    "stacktrace_jdbc_password": ("hard", "branch", pw_season),
}

# name: maker. The place is found when the files are written.
DECOYS = {
    "env_example_placeholder": lambda: "change" + "me",
    "readme_placeholder": lambda: "<your-stripe-key>",
    "git_commit_id": lambda: hexs(40),
    "npm_integrity": lambda: "sha512-" + b64(secrets.token_bytes(64)),
    "go_sum_hash": lambda: "h1:" + b64(secrets.token_bytes(32)),
    "seed_uuid": lambda: str(uuid.uuid4()),
    "ssh_public_key": ssh_public,
    "public_key_pem": public_pem,
    "spring_env_reference": lambda: "${MAIL_PASSWORD}",
    "node_env_reference": lambda: "process.env.SESSION_SECRET",
    "form_label": lambda: "Current password",
    "validation_message": lambda: "Password must have at least 12 characters",
    "german_translation": lambda: "Passwort vergessen?",
    "image_digest": lambda: "sha256:" + hexs(64),
    "file_checksum": lambda: hexs(64),
    "terraform_reference": lambda: "var.db_password",
    "aws_docs_example": lambda: "AK" + "IA" + "IOSFODNN7" + "EXAMPLE",
    "k8s_secret_name": lambda: "nordvik-api-db-credentials",
    "java_value_reference": lambda: "${nordvik.partner.api-key}",
    "secret_arn": lambda: "arn:aws:secretsmanager:eu-north-1:" + "0" * 12 + ":secret:worker/redis-" + rnd(6),
    "stripe_publishable_key": lambda: "pk" + "_live_" + rnd(48),
    "log_etag": lambda: hexs(32),
    "log_trace_id": lambda: hexs(32),
    "tracking_number": lambda: "NVF" + digits(15) + "NO",
    "ssm_path": lambda: "/nordvik/prod/worker/twilio-auth-token",
    "password_regex": lambda: r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{12,}$",
    "event_name": lambda: "password_reset_requested",
    "sentry_public_dsn": lambda: "https://" + hexs(32) + "@o" + digits(6) + ".ingest.sentry.io/" + digits(7),
    "unit_test_dummy": lambda: "not-a-real-" + "token",
    "redacted_log_value": lambda: "*" * 8,
    "slack_token_mask": lambda: "xo" + "xb-" + "x" * 12 + "-" + "x" * 24,
    "inline_png": lambda: b64(bytes.fromhex("89504e470d0a1a0a0000000d49484452") + secrets.token_bytes(140)),
    "oauth_client_id": lambda: digits(12) + "-" + rnd(32, string.ascii_lowercase + string.digits) + ".apps.googleusercontent.com",
    "vault_path": lambda: "vault:secret/data/nordvik/grafana#admin",
    "actions_secret_reference": lambda: "${{ secrets.SONAR_TOKEN }}",
    "host_key_fingerprint": lambda: "SHA256:" + b64(secrets.token_bytes(32)).rstrip("="),
    "terraform_lock_hash": lambda: "h1:" + b64(secrets.token_bytes(32)),
    "storage_key_name": lambda: "nordvik.admin.authToken",
    "openapi_idempotency_key": lambda: str(uuid.uuid4()),
    "jwks_modulus": lambda: b64u(b"\xc1" + secrets.token_bytes(255)),
}

# Random text that is not in the key: ordinary lock file hashes.
FILLERS = {
    "~sha512": lambda: "sha512-" + b64(secrets.token_bytes(64)),
    "~h1": lambda: "h1:" + b64(secrets.token_bytes(32)),
    "~hex64": lambda: hexs(64),
    "~trace": lambda: hexs(32),
    "~hex40": lambda: hexs(40),
    "~uuid": lambda: str(uuid.uuid4()),
}

F = {}     # path: template of the current version
OLD = {}   # (path, tag): template of an earlier version, or of a file that is deleted later
SIDE = {}  # path: template on the side branch only

# ---------------------------------------------------------------- root files
F[".gitignore"] = r'''
.env
.env.local
target/
node_modules/
dist/
*.class
*.iml
.idea/
.vscode/
.terraform/
__pycache__/
mobile/android/app/build/
'''
F["README.md"] = r'''
# Nordvik Freight platform

Everything that moves a parcel from the dock to the door.

| Folder | What | Who |
|---|---|---|
| `api/` | Spring Boot API | core team |
| `admin/` | Back-office front end (React + TS) | core team |
| `worker/` | Go worker: carrier sync, SMS, labels | Ravi's team |
| `mobile/` | Driver app | contractor, then core |
| `jobs/` | Nightly Python jobs | data |
| `infra/`, `k8s/` | Terraform and manifests | platform |

## Start locally

1. Copy `.env.example` to `.env` and fill it in.
2. `docker compose up -d db redis`
3. `cd api && ./mvnw spring-boot:run -Dspring-boot.run.profiles=local`

For the billing module you need a test key:

    export STRIPE_API_KEY=⟦readme_placeholder⟧

The last release that still supports the old label format is ⟦git_commit_id⟧.
'''
F[".env.example"] = r'''
# copy to .env
DB_HOST=localhost
DB_USER=nordvik
DB_PASSWORD=⟦env_example_placeholder⟧
REDIS_ADDR=localhost:6379
SENDGRID_API_KEY=
FEATURE_ROUTE_V2=false
'''
F["docker-compose.yml"] = r'''
version: "3.8"
services:
  db:
    image: postgres@⟦image_digest⟧
    ports: ["5432:5432"]
    environment:
      POSTGRES_USER: nordvik
      POSTGRES_PASSWORD: ${DB_PASSWORD}
  redis:
    image: redis:7-alpine
    ports: ["6379:6379"]
  reporting:
    build: ./jobs
    environment:
      # points at the shared staging db, local one has no history
      DATABASE_URL: postgres://reporting:⟦compose_postgres_url⟧@stg-db.nordvikfreight.net:5432/shipments
      TZ: Europe/Oslo
    depends_on: [db]
'''
F[".github/workflows/build.yml"] = r'''
name: build
on:
  push:
    branches: [main]
  pull_request:
jobs:
  api:
    runs-on: ubuntu-22.04
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-java@v4
        with: { distribution: temurin, java-version: "17" }
      - run: cd api && ./mvnw -B verify
      - name: Sonar
        run: cd api && ./mvnw -B sonar:sonar
        env:
          SONAR_TOKEN: ⟦actions_secret_reference⟧
  admin:
    runs-on: ubuntu-22.04
    steps:
      - uses: actions/checkout@v4
      - run: cd admin && npm ci && npm run build
'''
F[".gitlab-ci.yml"] = r'''
# still used for the on-prem mirror in Gdansk
stages: [build, push]
variables:
  REGISTRY: registry.nordvikfreight.net
  IMAGE: $REGISTRY/worker:$CI_COMMIT_SHORT_SHA

build-worker:
  stage: build
  script:
    - docker build -t $IMAGE worker

push-worker:
  stage: push
  only: [main]
  script:
    - docker login -u ci-pusher -p ⟦docker_login_password⟧ $REGISTRY
    - docker push $IMAGE
'''
F["CHANGELOG.md"] = r'''
# Changelog

## 4.2.0
- Route planner v2 behind a flag
- Drivers can sign out of all devices
- Token refresh no longer drops the locale

## 4.1.3
- Password reset mails use the new template
- Fix duplicate label when a carrier times out

## 4.0.0
- Java 17, Spring Boot 3
- Removed the legacy key exchange with the old WMS
'''

# ---------------------------------------------------------------- Java API
F["api/pom.xml"] = r'''
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.1.5</version>
  </parent>
  <groupId>net.nordvikfreight</groupId>
  <artifactId>api</artifactId>
  <version>4.2.0</version>
  <properties><java.version>17</java.version></properties>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-security</artifactId>
    </dependency>
    <dependency>
      <groupId>io.jsonwebtoken</groupId>
      <artifactId>jjwt</artifactId>
      <version>0.9.1</version>
    </dependency>
    <dependency>
      <groupId>org.postgresql</groupId>
      <artifactId>postgresql</artifactId>
      <scope>runtime</scope>
    </dependency>
  </dependencies>
</project>
'''
F["api/src/main/resources/application.yml"] = r'''
server:
  port: 8080
spring:
  application:
    name: nordvik-api
  datasource:
    url: jdbc:postgresql://${DB_HOST:localhost}:5432/shipments
    username: ${DB_USER}
    password: ${DB_PASSWORD}
  mail:
    host: smtp.nordvikfreight.net
    username: noreply
    password: ⟦spring_env_reference⟧
  flyway:
    locations: classpath:db/migration
nordvik:
  token-ttl: PT12H
  password-reset-ttl: PT30M
  partner:
    api-key: ${PARTNER_API_KEY:}
'''
F["api/src/main/resources/application-prod.yml"] = r'''
spring:
  datasource:
    url: jdbc:postgresql://prod-db-1.nordvikfreight.net:5432/shipments
    username: nordvik_api
    password: ⟦api_prod_db_password⟧
    hikari:
      maximum-pool-size: 40
      connection-timeout: 3000
logging:
  level:
    root: INFO
    net.nordvikfreight: INFO
management:
  endpoints:
    web:
      exposure:
        include: health,prometheus
'''
OLD["api/src/main/resources/application-prod.yml", "v1"] = r'''
spring:
  datasource:
    url: jdbc:postgresql://${DB_HOST}:5432/shipments
    username: nordvik_api
    password: ${DB_PASSWORD}
logging:
  level:
    root: INFO
'''
F["api/src/main/resources/billing.properties"] = r'''
# billing module, see BillingService
billing.currency=NOK
billing.retry.max=5
billing.stripe.secret-key=⟦stripe_live_key⟧
billing.stripe.publishable-key=⟦stripe_publishable_key⟧
billing.invoice.prefix=NVF
'''
F["api/src/main/resources/keys/partner-pub.pem"] = "\n⟦public_key_pem⟧\n"
F["api/src/main/java/net/nordvikfreight/api/ApiApplication.java"] = r'''
package net.nordvikfreight.api;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class ApiApplication {
    public static void main(String[] args) {
        SpringApplication.run(ApiApplication.class, args);
    }
}
'''
F["api/src/main/java/net/nordvikfreight/api/security/TokenService.java"] = r'''
package net.nordvikfreight.api.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import org.springframework.stereotype.Service;

@Service
public class TokenService {

    private static final Duration TTL = Duration.ofHours(12);
    // TODO(ravi): read from config before go-live
    private static final String SIGNING_SECRET = "⟦jwt_signing_secret⟧";

    public String issue(String userId, String role) {
        Instant now = Instant.now();
        return Jwts.builder()
                .setSubject(userId)
                .claim("role", role)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(now.plus(TTL)))
                .signWith(SignatureAlgorithm.HS384, SIGNING_SECRET)
                .compact();
    }

    public Claims verify(String token) {
        return Jwts.parser().setSigningKey(SIGNING_SECRET).parseClaimsJws(token).getBody();
    }
}
'''
F["api/src/main/java/net/nordvikfreight/api/security/PasswordPolicy.java"] = r'''
package net.nordvikfreight.api.security;

import java.util.Optional;
import java.util.Set;

/** Rules for passwords that back-office users choose. */
public final class PasswordPolicy {

    private static final int MIN_LENGTH = 12;
    private static final Set<String> BLOCKED = Set.of("nordvik", "freight", "qwerty");

    private PasswordPolicy() {}

    public static Optional<String> check(String password) {
        if (password == null || password.length() < MIN_LENGTH) {
            return Optional.of("⟦validation_message⟧");
        }
        String lower = password.toLowerCase();
        for (String word : BLOCKED) {
            if (lower.contains(word)) {
                return Optional.of("Password contains a blocked word");
            }
        }
        return Optional.empty();
    }
}
'''
F["api/src/main/java/net/nordvikfreight/api/partner/PartnerClient.java"] = r'''
package net.nordvikfreight.api.partner;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;

@Component
public class PartnerClient {

    private final RestTemplate http = new RestTemplate();

    @Value("⟦java_value_reference⟧")
    private String apiKey;

    public String rates(String origin, String destination, int grams) {
        HttpHeaders headers = new HttpHeaders();
        headers.set("X-Api-Key", apiKey);
        String url = "https://rates.palisade-carriers.net/v2/quote?from={o}&to={d}&g={g}";
        return http.exchange(url, HttpMethod.GET, new HttpEntity<>(headers), String.class,
                origin, destination, grams).getBody();
    }
}
'''
F["api/src/main/java/net/nordvikfreight/api/legacy/WmsImporter.java"] = r'''
package net.nordvikfreight.api.legacy;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import javax.sql.DataSource;
import org.springframework.stereotype.Component;

/** Reads pallets from the old warehouse system until Gdansk is migrated. */
@Component
public class WmsImporter {

    private final DataSource wms;

    public WmsImporter(DataSource wms) {
        this.wms = wms;
    }

    public List<String> openPallets(String warehouse) throws SQLException {
        // Connection c = DriverManager.getConnection("jdbc:oracle:thin:@wms-gdn:1521:WMS", "wms_ro", "⟦java_commented_password⟧");
        try (Connection c = wms.getConnection();
             PreparedStatement ps = c.prepareStatement(
                     "select pallet_no from pallets where wh = ? and closed_at is null")) {
            ps.setString(1, warehouse);
            List<String> out = new ArrayList<>();
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(rs.getString(1));
                }
            }
            return out;
        }
    }
}
'''
F["api/src/main/java/net/nordvikfreight/api/shipment/ShipmentController.java"] = r'''
package net.nordvikfreight.api.shipment;

import java.util.List;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/v1/shipments")
public class ShipmentController {

    private final ShipmentService service;

    public ShipmentController(ShipmentService service) {
        this.service = service;
    }

    @GetMapping("/{trackingNo}")
    public ResponseEntity<Shipment> get(@PathVariable String trackingNo) {
        return service.find(trackingNo).map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    @GetMapping("/late")
    public List<Shipment> late() {
        return service.lateToday();
    }

    @PostMapping
    public Shipment create(@RequestHeader("Idempotency-Key") String key, @RequestBody Shipment body) {
        return service.create(key, body);
    }
}
'''
F["api/src/main/java/net/nordvikfreight/api/shipment/Shipment.java"] = r'''
package net.nordvikfreight.api.shipment;

import java.time.Instant;
import java.util.UUID;

public record Shipment(UUID id, String trackingNo, String carrier, int grams,
                       String origin, String destination, Instant promisedAt, Instant deliveredAt) {

    public boolean isLate(Instant now) {
        return deliveredAt == null && promisedAt != null && promisedAt.isBefore(now);
    }
}
'''
F["api/src/main/java/net/nordvikfreight/api/shipment/ShipmentService.java"] = r'''
package net.nordvikfreight.api.shipment;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Service;

@Service
public class ShipmentService {

    private final Map<String, Shipment> byTracking = new ConcurrentHashMap<>();
    private final Map<String, Shipment> byIdempotencyKey = new ConcurrentHashMap<>();

    public Optional<Shipment> find(String trackingNo) {
        return Optional.ofNullable(byTracking.get(trackingNo));
    }

    public List<Shipment> lateToday() {
        Instant now = Instant.now();
        return byTracking.values().stream().filter(s -> s.isLate(now)).toList();
    }

    public Shipment create(String key, Shipment s) {
        return byIdempotencyKey.computeIfAbsent(key, k -> {
            byTracking.put(s.trackingNo(), s);
            return s;
        });
    }
}
'''
F["api/src/main/java/net/nordvikfreight/api/audit/AuditEvent.java"] = r'''
package net.nordvikfreight.api.audit;

public enum AuditEvent {
    LOGIN("login"),
    LOGIN_FAILED("login_failed"),
    PASSWORD_RESET("⟦event_name⟧"),
    TOKEN_REVOKED("token_revoked"),
    LABEL_PRINTED("label_printed");

    private final String code;

    AuditEvent(String code) {
        this.code = code;
    }

    public String code() {
        return code;
    }
}
'''
F["api/src/test/java/net/nordvikfreight/api/security/TokenServiceTest.java"] = r'''
package net.nordvikfreight.api.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class TokenServiceTest {

    private final TokenService tokens = new TokenService();

    @Test
    void roundTrip() {
        String t = tokens.issue("u-17", "dispatcher");
        assertEquals("u-17", tokens.verify(t).getSubject());
    }

    @Test
    void rejectsGarbage() {
        String token = "⟦unit_test_dummy⟧";
        assertThrows(RuntimeException.class, () -> tokens.verify(token));
    }
}
'''
F["api/src/test/resources/soap/bluefjord-booking.xml"] = r'''
<?xml version="1.0" encoding="UTF-8"?>
<!-- captured from the live gateway 2022-05-11, used by BluefjordClientTest -->
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
  <soapenv:Header>
    <wsse:Security>
      <wsse:UsernameToken>
        <wsse:Username>NORDVIK01</wsse:Username>
        <wsse:Password Type="PasswordText">⟦soap_fixture_password⟧</wsse:Password>
      </wsse:UsernameToken>
    </wsse:Security>
  </soapenv:Header>
  <soapenv:Body>
    <book:CreateBooking>
      <book:Service>EXPRESS09</book:Service>
      <book:Reference>⟦tracking_number⟧</book:Reference>
      <book:Weight unit="g">4200</book:Weight>
    </book:CreateBooking>
  </soapenv:Body>
</soapenv:Envelope>
'''
F["api/src/main/resources/db/migration/V1__init.sql"] = r'''
create table shipments (
    id           uuid primary key,
    tracking_no  varchar(24) not null unique,
    carrier      varchar(32) not null,
    grams        integer not null check (grams > 0),
    origin       varchar(64) not null,
    destination  varchar(64) not null,
    promised_at  timestamptz,
    delivered_at timestamptz
);

create table users (
    id            uuid primary key,
    email         varchar(200) not null unique,
    password_hash varchar(100) not null,
    role          varchar(20) not null default 'viewer'
);
create index shipments_promised_idx on shipments (promised_at) where delivered_at is null;
'''
F["api/src/main/resources/db/migration/V2__carriers.sql"] = r'''
create table carriers (
    id         uuid primary key,
    code       varchar(16) not null unique,
    label      varchar(64) not null,
    base_url   varchar(200),
    account_no varchar(32),
    credential varchar(200)
);

insert into carriers (id, code, label, base_url) values
    ('⟦seed_uuid⟧', 'PICKUP', 'Own pickup', null);
'''
F["api/src/main/resources/db/migration/V7__reporting_role.sql"] = r'''
-- read only role for the BI people
do $$
begin
    if not exists (select from pg_roles where rolname = 'bi_reader') then
        create role bi_reader login password '⟦sql_role_password⟧';
    end if;
end
$$;
grant usage on schema public to bi_reader;
grant select on shipments, carriers to bi_reader;
'''
F["tools/db/seed_carriers.sql"] = r'''
-- dumped from staging, 2023-02-14 (pg_dump --data-only -t carriers --inserts)
SET client_encoding = 'UTF8';

INSERT INTO public.carriers VALUES ('⟦~uuid⟧', 'PALISADE', 'Palisade Carriers', 'https://rates.palisade-carriers.net/v2', '40077120', NULL);
INSERT INTO public.carriers VALUES ('⟦~uuid⟧', 'BLUEFJORD', 'Bluefjord Parcel', 'https://gw.bluefjord-parcel.net/api', '7711-NVF', '⟦seed_carrier_credential⟧');
INSERT INTO public.carriers VALUES ('⟦~uuid⟧', 'TUNDRA', 'Tundra Express', NULL, NULL, NULL);
'''

# ---------------------------------------------------------------- admin front end
F["admin/package.json"] = r'''
{
  "name": "@nordvik/admin",
  "version": "4.2.0",
  "private": true,
  "scripts": {
    "dev": "vite",
    "build": "tsc && vite build",
    "test": "vitest run",
    "e2e": "playwright test"
  },
  "dependencies": {
    "@nordvik/ui-kit": "^2.3.0",
    "react": "^18.2.0",
    "react-dom": "^18.2.0"
  },
  "devDependencies": {
    "@playwright/test": "^1.38.0",
    "typescript": "^5.2.2",
    "vite": "^4.4.9",
    "vitest": "^0.34.4"
  }
}
'''
F["admin/package-lock.json"] = r'''
{
  "name": "@nordvik/admin",
  "version": "4.2.0",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/react": {
      "version": "18.2.0",
      "resolved": "https://registry.npmjs.org/react/-/react-18.2.0.tgz",
      "integrity": "⟦npm_integrity⟧"
    },
    "node_modules/react-dom": {
      "version": "18.2.0",
      "resolved": "https://registry.npmjs.org/react-dom/-/react-dom-18.2.0.tgz",
      "integrity": "⟦~sha512⟧"
    },
    "node_modules/js-tokens": {
      "version": "4.0.0",
      "resolved": "https://registry.npmjs.org/js-tokens/-/js-tokens-4.0.0.tgz",
      "integrity": "⟦~sha512⟧"
    }
  }
}
'''
F["admin/.npmrc"] = r'''
@nordvik:registry=https://npm.nordvikfreight.net/
//npm.nordvikfreight.net/:_authToken=⟦npm_token⟧
save-exact=true
'''
F["admin/server/session.ts"] = r'''
import session from 'express-session';

if (!process.env.SESSION_STORE_URL) {
  console.warn('no session store configured, sessions stay in memory');
}

export const sessionMiddleware = session({
  name: 'nvf.sid',
  secret: ⟦node_env_reference⟧ as string,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', maxAge: 12 * 3600 * 1000 },
});
'''
F["admin/server/notify.ts"] = r'''
type Level = 'info' | 'warn' | 'page';

const HOOK = '⟦slack_webhook⟧';

const EMOJI: Record<Level, string> = { info: ':package:', warn: ':warning:', page: ':rotating_light:' };

export async function notifyDispatch(level: Level, text: string): Promise<void> {
  const res = await fetch(HOOK, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ text: `${EMOJI[level]} ${text}` }),
  });
  if (!res.ok) {
    console.error('dispatch notification failed', res.status);
  }
}
'''
F["admin/src/api/client.ts"] = r'''
export const AUTH_STORAGE_KEY = '⟦storage_key_name⟧';

export class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = window.localStorage.getItem(AUTH_STORAGE_KEY);
  const headers = new Headers(init.headers);
  headers.set('accept', 'application/json');
  if (token) headers.set('authorization', `Bearer ${token}`);
  const res = await fetch(`/api/v1${path}`, { ...init, headers });
  if (res.status === 401) {
    window.localStorage.removeItem(AUTH_STORAGE_KEY);
    window.location.assign('/login');
  }
  if (!res.ok) throw new ApiError(res.status, await res.text());
  return (await res.json()) as T;
}
'''
F["admin/src/pages/ChangePassword.tsx"] = r'''
import { FormEvent, useState } from 'react';
import { api } from '../api/client';
import { isStrong } from '../lib/validate';

export function ChangePassword() {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!isStrong(next)) {
      setError('Choose a stronger password');
      return;
    }
    await api('/me/password', { method: 'PUT', body: JSON.stringify({ current, next }) });
  }

  return (
    <form onSubmit={submit}>
      <label htmlFor="current">⟦form_label⟧</label>
      <input id="current" type="password" value={current} onChange={(e) => setCurrent(e.target.value)} />
      <label htmlFor="next">New password</label>
      <input id="next" type="password" value={next} onChange={(e) => setNext(e.target.value)} />
      {error && <p role="alert">{error}</p>}
      <button type="submit">Save</button>
    </form>
  );
}
'''
F["admin/src/pages/Shipments.tsx"] = r'''
import { useEffect, useState } from 'react';
import { api } from '../api/client';

interface Shipment {
  id: string;
  trackingNo: string;
  carrier: string;
  promisedAt: string | null;
}

export function Shipments() {
  const [rows, setRows] = useState<Shipment[]>([]);
  useEffect(() => {
    api<Shipment[]>('/shipments/late').then(setRows).catch(console.error);
  }, []);
  return (
    <table>
      <thead>
        <tr><th>Tracking</th><th>Carrier</th><th>Promised</th></tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.id}><td>{r.trackingNo}</td><td>{r.carrier}</td><td>{r.promisedAt ?? 'unknown'}</td></tr>
        ))}
      </tbody>
    </table>
  );
}
'''
F["admin/src/lib/validate.ts"] = r'''
const STRONG = /⟦password_regex⟧/;
const TRACKING = /^NVF\d{15}NO$/;

export const isStrong = (password: string): boolean => STRONG.test(password);
export const isTracking = (value: string): boolean => TRACKING.test(value.trim().toUpperCase());
'''
F["admin/src/lib/sentry.ts"] = r'''
import * as Sentry from '@sentry/react';

export function initSentry(release: string) {
  Sentry.init({
    dsn: '⟦sentry_public_dsn⟧',
    release,
    tracesSampleRate: 0.05,
    beforeSend(event) {
      delete event.request?.cookies;
      return event;
    },
  });
}
'''
F["admin/src/i18n/de.json"] = r'''
{
  "login.title": "Anmelden",
  "login.password": "Passwort",
  "login.forgot": "⟦german_translation⟧",
  "login.submit": "Weiter",
  "shipments.late": "Verspätete Sendungen",
  "token.expired": "Ihre Sitzung ist abgelaufen"
}
'''
F["admin/src/styles/logo.css"] = r'''
.logo {
  width: 32px;
  height: 32px;
  background: url("data:image/png;base64,⟦inline_png⟧") no-repeat center;
}
.logo--dark { filter: invert(1); }
'''
F["admin/e2e/login.spec.ts"] = r'''
import { expect, test } from '@playwright/test';

test.describe('login on staging', () => {
  test.use({ baseURL: 'https://admin.stg.nordvikfreight.net' });

  test('dispatcher sees late shipments', async ({ page }) => {
    await page.goto('/login');
    await page.fill('#email', 'e2e.dispatcher@nordvikfreight.net');
    await page.fill('#pwd', '⟦e2e_login_password⟧');
    await page.click('button[type=submit]');
    await expect(page.getByRole('heading', { name: 'Late shipments' })).toBeVisible();
  });

  test('empty form shows a hint', async ({ page }) => {
    await page.goto('/login');
    await page.click('button[type=submit]');
    await expect(page.getByRole('alert')).toContainText('Enter your password');
  });
});
'''

# ---------------------------------------------------------------- Go worker
F["worker/go.mod"] = r'''
module nordvikfreight.net/worker

go 1.21

require (
	github.com/redis/go-redis/v9 v9.2.1
	go.uber.org/zap v1.26.0
)
'''
F["worker/go.sum"] = r'''
github.com/redis/go-redis/v9 v9.2.1 ⟦go_sum_hash⟧
github.com/redis/go-redis/v9 v9.2.1/go.mod ⟦~h1⟧
go.uber.org/zap v1.26.0 ⟦~h1⟧
go.uber.org/zap v1.26.0/go.mod ⟦~h1⟧
'''
F["worker/Dockerfile"] = r'''
FROM golang:1.21-alpine AS build
RUN apk add --no-cache git
WORKDIR /src
COPY go.mod go.sum ./
# the label library is on the old gitlab
RUN git clone --depth 1 https://oauth2:⟦gitlab_clone_token⟧@git.nordvikfreight.net/labels/zpl.git /src/third_party/zpl
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /worker ./cmd/worker

FROM gcr.io/distroless/static
COPY --from=build /worker /worker
ENTRYPOINT ["/worker"]
'''
F["worker/cmd/worker/main.go"] = r'''
package main

import (
	"context"
	"log"
	"os/signal"
	"syscall"
	"time"

	"nordvikfreight.net/worker/internal/carrier"
	"nordvikfreight.net/worker/internal/config"
	"nordvikfreight.net/worker/internal/queue"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	cfg := config.Load()
	q, err := queue.Open(ctx, cfg.RedisURL)
	if err != nil {
		log.Fatalf("queue: %v", err)
	}
	tick := time.NewTicker(cfg.SyncEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := carrier.SyncAll(ctx, q); err != nil {
				log.Printf("sync: %v", err)
			}
		}
	}
}
'''
F["worker/internal/config/config.go"] = r'''
package config

import (
	"os"
	"time"
)

type Config struct {
	RedisURL    string
	TwilioSID   string
	TwilioToken string
	SyncEvery   time.Duration
}

func env(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return fallback
}

// Load reads the settings. The fallbacks are for the box in Gdansk, which has no env file.
func Load() Config {
	return Config{
		RedisURL:    env("REDIS_URL", "redis://:⟦redis_url_password⟧@cache-gdn.nordvikfreight.net:6379/2"),
		TwilioSID:   env("TWILIO_ACCOUNT_SID", ""),
		TwilioToken: env("TWILIO_AUTH_TOKEN", "⟦twilio_auth_token⟧"),
		SyncEvery:   5 * time.Minute,
	}
}
'''
F["worker/internal/queue/queue.go"] = r'''
package queue

import (
	"context"
	"fmt"

	"github.com/redis/go-redis/v9"
)

type Queue struct{ rdb *redis.Client }

func Open(ctx context.Context, url string) (*Queue, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("parse redis url: %w", err)
	}
	rdb := redis.NewClient(opt)
	return &Queue{rdb: rdb}, rdb.Ping(ctx).Err()
}

func (q *Queue) Push(ctx context.Context, topic string, body []byte) error {
	return q.rdb.LPush(ctx, "nvf:"+topic, body).Err()
}
'''
F["worker/internal/carrier/registry.go"] = r'''
package carrier

type account struct {
	code     string
	endpoint string
	customer string
	pass     string
}

// accounts lists the carriers that have no OAuth yet.
var accounts = []account{
	{"TUNDRA", "https://edi.tundra-express.net/pull", "nvf-0091", "⟦go_struct_positional⟧"},
	{"PICKUP", "", "", ""},
}

func lookup(code string) (account, bool) {
	for _, a := range accounts {
		if a.code == code {
			return a, true
		}
	}
	return account{}, false
}
'''
F["worker/internal/carrier/sync.go"] = r'''
package carrier

import (
	"context"
	"fmt"
	"io"
	"net/http"

	"nordvikfreight.net/worker/internal/queue"
)

// SyncAll pulls new events from each carrier and puts them on the queue.
func SyncAll(ctx context.Context, q *queue.Queue) error {
	for _, a := range accounts {
		if a.endpoint == "" {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.endpoint, nil)
		if err != nil {
			return err
		}
		req.SetBasicAuth(a.customer, a.pass)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return fmt.Errorf("%s: %w", a.code, err)
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
		res.Body.Close()
		if err != nil {
			return err
		}
		if err := q.Push(ctx, "events:"+a.code, body); err != nil {
			return err
		}
	}
	return nil
}
'''
F["worker/internal/webhook/verify.go"] = r'''
package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// Valid checks the X-Bluefjord-Signature header.
func Valid(body []byte, signature string) bool {
	mac := hmac.New(sha256.New, []byte("⟦hmac_inline_key⟧"))
	mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(want), []byte(signature))
}
'''

# ---------------------------------------------------------------- mobile
F["mobile/package.json"] = r'''
{
  "name": "nordvik-driver",
  "version": "1.9.2",
  "private": true,
  "scripts": { "android": "react-native run-android", "ios": "react-native run-ios" },
  "dependencies": {
    "react": "18.2.0",
    "react-native": "0.72.4",
    "react-native-keychain": "8.1.2"
  }
}
'''
F["mobile/src/config.ts"] = r'''
export const API_URL = 'https://api.nordvikfreight.net/v1';

// Web client id from the Google console, it is in every build anyway
export const GOOGLE_CLIENT_ID = '⟦oauth_client_id⟧';

export const SCAN_TIMEOUT_MS = 8000;
export const MAX_OFFLINE_SCANS = 500;
'''
F["mobile/src/api/upload.ts"] = r'''
import { API_URL } from '../config';

export interface Scan {
  trackingNo: string;
  at: string;
  lat?: number;
  lon?: number;
}

export async function uploadScans(scans: Scan[]): Promise<boolean> {
  const res = await fetch(`${API_URL}/scans/bulk`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      // the gateway lets us skip login with this, move to keychain later
      'x-nvf-device': '⟦mobile_header_value⟧',
    },
    body: JSON.stringify({ scans }),
  });
  return res.status === 202;
}
'''
F["mobile/src/screens/LoginScreen.tsx"] = r'''
import React, { useState } from 'react';
import { Button, Text, TextInput, View } from 'react-native';
import * as Keychain from 'react-native-keychain';
import { API_URL } from '../config';

export function LoginScreen({ onDone }: { onDone: () => void }) {
  const [driverNo, setDriverNo] = useState('');
  const [pin, setPin] = useState('');
  const [failed, setFailed] = useState(false);

  const login = async () => {
    const res = await fetch(`${API_URL}/drivers/login`, {
      method: 'POST',
      body: JSON.stringify({ driverNo, pin }),
    });
    if (!res.ok) return setFailed(true);
    const { token } = await res.json();
    await Keychain.setGenericPassword(driverNo, token);
    onDone();
  };

  return (
    <View>
      <TextInput placeholder="Driver number" value={driverNo} onChangeText={setDriverNo} />
      <TextInput placeholder="PIN" secureTextEntry value={pin} onChangeText={setPin} />
      {failed && <Text>Wrong number or PIN</Text>}
      <Button title="Start shift" onPress={login} />
    </View>
  );
}
'''
F["mobile/android/app/build.gradle"] = r'''
apply plugin: "com.android.application"

android {
    namespace "net.nordvikfreight.driver"
    compileSdkVersion 33
    defaultConfig {
        applicationId "net.nordvikfreight.driver"
        minSdkVersion 24
        versionCode 192
        versionName "1.9.2"
    }
    signingConfigs {
        release {
            storeFile file("nordvik-release.keystore")
            storePassword "⟦keystore_password⟧"
            keyAlias "driver"
            keyPassword System.getenv("DRIVER_KEY_PASSWORD")
        }
    }
    buildTypes {
        release {
            signingConfig signingConfigs.release
            minifyEnabled true
        }
    }
}
'''

# ---------------------------------------------------------------- Python jobs
F["jobs/requirements.txt"] = r'''
pandas==2.1.1
psycopg2-binary==2.9.9
requests==2.31.0
azure-storage-blob==12.18.3
slack_sdk==3.23.0
pymssql==2.2.8
'''
F["jobs/Dockerfile"] = r'''
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
CMD ["python", "nightly_report.py"]
'''
F["jobs/settings.py"] = r'''
"""Settings for the nightly jobs."""
import os

REPORT_DIR = os.environ.get("REPORT_DIR", "/tmp/reports")
TIMEZONE = "Europe/Oslo"

SLACK_CHANNEL = "#ops-reports"
SLACK_TOKEN = "⟦slack_bot_token⟧"

GEOCODER_URL = "https://maps.googleapis.com/maps/api/geocode/json"
GEOCODER_KEY = "⟦google_geocoding_key⟧"

MAX_ROWS = 250_000
'''
F["jobs/nightly_report.py"] = r'''
"""Send the late shipment report to Slack each night."""
import os

import pandas as pd
import psycopg2
from slack_sdk import WebClient

import settings

QUERY = """
select carrier, count(*) as late
from shipments
where delivered_at is null and promised_at < now()
group by carrier order by late desc
"""


def load() -> pd.DataFrame:
    with psycopg2.connect(os.environ["DATABASE_URL"]) as conn:
        return pd.read_sql(QUERY, conn)


def main() -> None:
    frame = load()
    text = "No late shipments" if frame.empty else frame.to_string(index=False)
    client = WebClient(token=settings.SLACK_TOKEN)
    client.chat_postMessage(channel=settings.SLACK_CHANNEL, text=f"```{text}```")


if __name__ == "__main__":
    main()
'''
F["jobs/wms_sync.py"] = r'''
"""Copy stock levels from the warehouse database. Runs at 03:15."""
import csv
import sys

import pymssql


def rows(warehouse: str):
    conn = pymssql.connect("wms-osl.nordvikfreight.net", "svc_stock", "⟦python_positional_password⟧", "WMS_PROD")
    try:
        cur = conn.cursor()
        cur.execute("select sku, qty, bin from stock where wh = %s", (warehouse,))
        yield from cur
    finally:
        conn.close()


def main() -> int:
    out = csv.writer(sys.stdout)
    out.writerow(["sku", "qty", "bin"])
    for row in rows(sys.argv[1] if len(sys.argv) > 1 else "OSL"):
        out.writerow(row)
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''
F["jobs/archive_labels.py"] = r'''
"""Move label PDFs older than 90 days to cold storage."""
import datetime as dt
import pathlib

from azure.storage.blob import BlobServiceClient

CONN = (
    "DefaultEndpointsProtocol=https;AccountName=nordviklabels;"
    "AccountKey=⟦azure_account_key⟧;"
    "EndpointSuffix=core.windows.net"
)
KEEP = dt.timedelta(days=90)


def main(folder: str = "/var/labels") -> None:
    box = BlobServiceClient.from_connection_string(CONN).get_container_client("labels")
    limit = dt.datetime.now() - KEEP
    for pdf in pathlib.Path(folder).glob("*.pdf"):
        if dt.datetime.fromtimestamp(pdf.stat().st_mtime) < limit:
            with pdf.open("rb") as fh:
                box.upload_blob(pdf.name, fh, overwrite=True)
            pdf.unlink()


if __name__ == "__main__":
    main()
'''
F["jobs/notebooks/carrier_delay.ipynb"] = r'''
{
 "cells": [
  {
   "cell_type": "markdown",
   "metadata": {},
   "source": ["# Which carrier is late, and why\n", "Quick look for the Q3 review."]
  },
  {
   "cell_type": "code",
   "execution_count": 3,
   "metadata": {},
   "outputs": [
    {
     "data": {
      "text/plain": [
       "{'host': 'prod-replica.nordvikfreight.net',\n",
       " 'dbname': 'shipments',\n",
       " 'user': 'analyst_hk',\n",
       " 'password': '⟦notebook_output_password⟧'}"
      ]
     },
     "execution_count": 3,
     "metadata": {},
     "output_type": "execute_result"
    }
   ],
   "source": ["import os, json\n", "cfg = json.load(open(os.path.expanduser('~/.nvf.json')))\n", "cfg"]
  },
  {
   "cell_type": "code",
   "execution_count": 4,
   "metadata": {},
   "outputs": [],
   "source": ["df = pd.read_sql('select carrier, promised_at, delivered_at from shipments', psycopg2.connect(**cfg))"]
  }
 ],
 "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"}},
 "nbformat": 4,
 "nbformat_minor": 5
}
'''

# ---------------------------------------------------------------- Terraform
F["infra/main.tf"] = r'''
terraform {
  required_version = ">= 1.5"
  backend "s3" {
    bucket = "nordvik-terraform-state"
    key    = "platform/terraform.tfstate"
    region = "eu-north-1"
  }
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.20" }
  }
}

provider "aws" {
  region = var.region
}

module "network" {
  source = "./network"
  cidr   = "10.40.0.0/16"
}
'''
F["infra/variables.tf"] = r'''
variable "region" {
  type    = string
  default = "eu-north-1"
}

variable "db_instance_class" {
  type    = string
  default = "db.r6g.large"
}

variable "db_password" {
  description = "Master password for the shipments database"
  type        = string
  default     = "⟦tf_default_db_password⟧"
}
'''
F["infra/rds.tf"] = r'''
resource "aws_db_instance" "shipments" {
  identifier              = "nordvik-shipments"
  engine                  = "postgres"
  engine_version          = "15.4"
  instance_class          = var.db_instance_class
  allocated_storage       = 200
  username                = "nordvik_master"
  password                = ⟦terraform_reference⟧
  storage_encrypted       = true
  backup_retention_period = 14
  deletion_protection     = true
}
'''
F["infra/bastion.tf"] = r'''
resource "aws_key_pair" "ops" {
  key_name   = "ops-2023"
  public_key = "⟦ssh_public_key⟧ ops@nordvikfreight.net"
}

resource "aws_instance" "bastion" {
  ami           = data.aws_ami.debian.id
  instance_type = "t4g.nano"
  key_name      = aws_key_pair.ops.key_name
  tags          = { Name = "bastion" }
}

data "aws_ami" "debian" {
  most_recent = true
  owners      = ["136693071363"]
  filter {
    name   = "name"
    values = ["debian-12-arm64-*"]
  }
}
'''
F["infra/worker.tf"] = r'''
data "aws_ssm_parameter" "twilio" {
  name            = "⟦ssm_path⟧"
  with_decryption = true
}

data "aws_secretsmanager_secret" "redis" {
  arn = "⟦secret_arn⟧"
}

resource "aws_iam_role" "worker" {
  name               = "nordvik-worker"
  assume_role_policy = data.aws_iam_policy_document.worker_trust.json
}
'''
F["infra/network/main.tf"] = r'''
variable "cidr" {
  type = string
}

resource "aws_vpc" "main" {
  cidr_block           = var.cidr
  enable_dns_hostnames = true
}

resource "aws_subnet" "private" {
  count             = 3
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(var.cidr, 4, count.index)
  availability_zone = element(["eu-north-1a", "eu-north-1b", "eu-north-1c"], count.index)
}
'''
F["infra/.terraform.lock.hcl"] = r'''
# This file is maintained automatically by "terraform init".
provider "registry.terraform.io/hashicorp/aws" {
  version     = "5.20.1"
  constraints = "~> 5.20"
  hashes = [
    "⟦terraform_lock_hash⟧",
    "zh:⟦~hex64⟧",
    "zh:⟦~hex64⟧",
  ]
}
'''

# ---------------------------------------------------------------- Kubernetes
F["k8s/api/deployment.yaml"] = r'''
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nordvik-api
  labels: { app: nordvik-api }
spec:
  replicas: 3
  selector:
    matchLabels: { app: nordvik-api }
  template:
    metadata:
      labels: { app: nordvik-api }
    spec:
      containers:
        - name: api
          image: registry.nordvikfreight.net/api:4.2.0
          ports: [{ containerPort: 8080 }]
          env:
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: ⟦k8s_secret_name⟧
                  key: password
          readinessProbe:
            httpGet: { path: /actuator/health, port: 8080 }
'''
F["k8s/worker/deployment.yaml"] = r'''
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nordvik-worker
spec:
  replicas: 2
  selector:
    matchLabels: { app: nordvik-worker }
  template:
    metadata:
      labels: { app: nordvik-worker }
    spec:
      containers:
        - name: worker
          image: registry.nordvikfreight.net/worker:4.2.0
          envFrom:
            - secretRef: { name: worker-env }
          resources:
            limits: { memory: 256Mi }
'''
F["k8s/worker/worker-env.yaml"] = r'''
apiVersion: v1
kind: Secret
metadata:
  name: worker-env
  namespace: logistics
type: Opaque
data:
  LABEL_DB_PASSWORD: ⟦k8s_secret_b64⟧
stringData:
  LOG_LEVEL: info
'''
F["k8s/monitoring/grafana-values.yaml"] = r'''
# helm upgrade --install grafana grafana/grafana -f grafana-values.yaml
replicas: 1
adminUser: admin
adminPassword: ⟦grafana_admin_password⟧
persistence:
  enabled: true
  size: 10Gi
ingress:
  enabled: true
  hosts: [grafana.nordvikfreight.net]
'''
F["k8s/monitoring/alertmanager.yaml"] = r'''
route:
  receiver: ops
  group_by: [alertname, namespace]
  group_wait: 30s
receivers:
  - name: ops
    webhook_configs:
      - url: http://alert-relay.monitoring.svc:9095/hook
        http_config:
          authorization:
            # filled in by the vault injector
            credentials: ⟦vault_path⟧
'''

# ---------------------------------------------------------------- scripts and data
F["scripts/release.sh"] = r'''
#!/usr/bin/env bash
# Create a GitHub release from the changelog. Usage: release.sh 4.2.0
set -euo pipefail
version="$1"
GH_TOKEN="⟦github_pat_ci⟧"

notes=$(awk "/^## $version/{f=1;next}/^## /{f=0}f" CHANGELOG.md)
git tag -a "v$version" -m "Release $version"
git push origin "v$version"
curl -fsS -H "Authorization: Bearer $GH_TOKEN" \
  -d "$(jq -n --arg t "v$version" --arg b "$notes" '{tag_name:$t, body:$b}')" \
  https://api.github.com/repos/nordvik-freight/platform/releases
'''
F["scripts/reindex.sh"] = r'''
#!/bin/sh
# Rebuild the shipment search index. Safe to run in the day.
set -eu
HOST="https://search.nordvikfreight.net:9200"
for idx in shipments carriers drivers; do
  echo "reindex $idx"
  curl -sf -u elastic:⟦curl_basic_password⟧ -X POST "$HOST/$idx/_forcemerge?max_num_segments=1"
done
'''
F["scripts/pull_manifests.sh"] = r'''
#!/bin/bash
# Tundra still sends the manifests over plain FTP
cd /var/spool/manifests || exit 1
ftp -inv ftp.tundra-express.net <<EOF
user nordvik_in ⟦ftp_heredoc_password⟧
binary
cd outgoing
mget MAN*.csv
bye
EOF
find . -name 'MAN*.csv' -mtime +30 -delete
'''
F["scripts/crontab.gdansk"] = r'''
# crontab -l from the Gdansk box, keep in sync by hand
MAILTO=ops@nordvikfreight.net
*/10 * * * * /opt/nordvik/scripts/pull_manifests.sh >/dev/null
15 3 * * *   cd /opt/nordvik/jobs && ./venv/bin/python wms_sync.py GDN > /var/spool/stock.csv
40 2 * * 0   mysqldump -h 10.12.0.8 -uroot -p⟦mysqldump_flag_password⟧ timeclock | gzip > /backup/timeclock.sql.gz
'''
F["scripts/check_downloads.sh"] = r'''
#!/bin/sh
# Verify the printer firmware before we push it to the depots
set -eu
cat > /tmp/firmware.sums <<EOF
⟦file_checksum⟧  zt411-v92.21.16.zip
⟦~hex64⟧  zt421-v92.21.16.zip
EOF
cd /srv/firmware && sha256sum -c /tmp/firmware.sums
'''
F["tools/carrier_portals.csv"] = r'''
carrier,portal,login,pw,owner,last_checked
Palisade,https://my.palisade-carriers.net,sso,,Ingrid,2023-08-01
Bluefjord,https://kunde.bluefjord-parcel.net,nordvik-ops,⟦carrier_csv_password⟧,Marek,2023-08-01
Tundra,https://portal.tundra-express.net,sso,,Marek,2023-07-19
'''
F["tools/postman/partner-gateway.json"] = r'''
{
  "info": {
    "name": "Partner gateway",
    "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
  },
  "item": [
    {
      "name": "Create booking",
      "request": {
        "method": "POST",
        "header": [
          { "key": "Content-Type", "value": "application/json" },
          { "key": "Authorization", "value": "Basic ⟦postman_basic_header⟧" }
        ],
        "url": "https://partner.nordvikfreight.net/v1/bookings",
        "body": { "mode": "raw", "raw": "{\"service\":\"EXPRESS09\",\"grams\":4200}" }
      }
    }
  ]
}
'''
F["tools/http/dispatch.http"] = r'''
### late shipments, used by the wall board
GET https://api.nordvikfreight.net/v1/shipments/late
Accept: application/json
Authorization: Bearer ⟦long_lived_jwt⟧

### health
GET https://api.nordvikfreight.net/actuator/health
'''
F["tools/samples/gateway-access.log"] = r'''
10.40.3.18 - - [04/Sep/2023:06:12:01 +0200] "GET /v1/shipments/late HTTP/1.1" 200 1822 "-" "wallboard/1.3" trace=⟦log_trace_id⟧
10.40.3.18 - - [04/Sep/2023:06:12:04 +0200] "GET /v1/labels/8812.pdf HTTP/1.1" 304 0 etag="⟦log_etag⟧" trace=⟦~trace⟧
185.71.22.9 - - [04/Sep/2023:06:12:09 +0200] "GET /partner/v1/track?ref=88120&api_key=⟦access_log_key⟧ HTTP/1.1" 200 642 "-" "palisade-sync/2.0" trace=⟦~trace⟧
10.40.3.22 - - [04/Sep/2023:06:12:15 +0200] "POST /v1/login user=ingrid password=⟦redacted_log_value⟧ HTTP/1.1" 401 98 trace=⟦~trace⟧
10.40.3.18 - - [04/Sep/2023:06:13:01 +0200] "GET /v1/shipments/late HTTP/1.1" 200 1822 "-" "wallboard/1.3" trace=⟦~trace⟧
'''

# ---------------------------------------------------------------- docs
F["docs/architecture.md"] = r'''
# Architecture

    driver app ---> gateway ---> api ---> postgres
                                  |
    carriers  <--- worker <--- redis

- The API owns the shipment. Nobody else writes to the table.
- The worker is the only part that talks to carriers.
- Secrets are read from the environment. (Aim, not reality everywhere. See NVF-812.)

## Tokens

Users get a token for 12 hours. Drivers get a token for one shift.
'''
F["docs/onboarding.md"] = r'''
# First week

1. Get your laptop from Ingrid and turn on disk encryption.
2. Ask for GitHub and AWS access. For the AWS CLI, the key looks like this
   (sample from the AWS docs): `⟦aws_docs_example⟧`.
3. Shared admin account for the carrier console (we have only one seat, so we share the second factor).
   Add this to your authenticator app:

       otpauth://totp/Palisade:ops@nordvikfreight.net?secret=⟦totp_seed⟧&issuer=Palisade

4. For the Slack bot you need your own token, it starts like `⟦slack_token_mask⟧`.
5. SSH to the bastion. The first time, compare the host key: `⟦host_key_fingerprint⟧`.
'''
F["docs/runbook-lager-gdansk.md"] = r'''
# Notfallplan Lager Gdansk

Gilt, wenn das WMS nicht antwortet.

1. Prüfen, ob der Server läuft: `ping wms-gdn`
2. Per Remotedesktop auf `wms-gdn` anmelden.
   Benutzer: `lagerleitung`, Kennwort: `⟦german_runbook_password⟧`
3. Dienst "WMS Connector" neu starten.
4. Etikettendrucker aus- und einschalten.
5. Wenn nichts hilft: Marek anrufen (Durchwahl 114).
'''
F["docs/api/openapi.yaml"] = r'''
openapi: 3.0.3
info:
  title: Nordvik Freight API
  version: 4.2.0
paths:
  /v1/shipments:
    post:
      summary: Create a shipment
      parameters:
        - name: Idempotency-Key
          in: header
          required: true
          schema: { type: string, format: uuid }
          example: ⟦openapi_idempotency_key⟧
      responses:
        "200": { description: Created }
components:
  securitySchemes:
    bearer:
      type: http
      scheme: bearer
      bearerFormat: JWT
'''
F["docs/api/jwks-sample.json"] = r'''
{
  "keys": [
    {
      "kty": "RSA",
      "use": "sig",
      "alg": "RS256",
      "kid": "partner-2023-01",
      "e": "AQAB",
      "n": "⟦jwks_modulus⟧"
    }
  ]
}
'''
F["docs/meetings/2023-03-16-ops-sync.md"] = r'''
# Ops sync 16 March 2023

Present: Ingrid, Marek, Ravi, Helene

- Palisade changed the cut-off to 16:30. Helene tells the depots.
- Label printer in Bergen jams again. New roller ordered.
- WMS: nobody could log in as the shift account on Monday. Marek reset it, it's ⟦meeting_wms_password⟧ now, same user as before. Please don't change it again without telling the night shift.
- Route planner v2: Ravi wants two more weeks.

Actions
- [ ] Marek: move the shift account to SSO
- [x] Ingrid: call Bluefjord about the double invoices
'''
F["docs/incidents/2023-06-tundra-outage.md"] = r'''
# Incident: no Tundra events for 9 hours

Chat from #ops, pasted for the timeline:

> **marek** 07:41 manifests stopped at 22:10 yesterday
> **ravi** 07:43 can you get on their sftp by hand?
> **marek** 07:44 who has the login
> **ingrid** 07:46 nordvik-backup / ⟦chat_sftp_password⟧
> **marek** 07:47 thx, works. files are there, so it is our side
> **ravi** 08:02 disk full on the gdansk box. cleaning up

## Cause
Old manifests were never deleted.

## Repair
`pull_manifests.sh` now deletes files after 30 days.
'''

# ---------------------------------------------------------------- not tracked
UNTRACKED = {".env": r'''
DB_HOST=localhost
DB_USER=nordvik
DB_PASSWORD=
REDIS_ADDR=localhost:6379
SENDGRID_API_KEY=⟦sendgrid_key⟧
FEATURE_ROUTE_V2=true
'''}

# ---------------------------------------------------------------- deleted later
OLD["scripts/deploy_old.sh", "v1"] = r'''
#!/bin/bash
# deploy the api jar to the two vm's. ask Tomasz if it breaks
export AWS_ACCESS_KEY_ID=⟦aws_key_id⟧
export AWS_SECRET_ACCESS_KEY=⟦aws_secret_key⟧
export AWS_DEFAULT_REGION=eu-north-1

aws s3 cp api/target/api.jar s3://nordvik-releases/api.jar
for host in app1 app2; do
  sshpass -p '⟦sshpass_password⟧' ssh deploy@$host.nordvikfreight.net 'sudo /opt/nordvik/pull-and-restart.sh'
done
'''
OLD["scripts/keys/deploy_rsa", "v1"] = "\n⟦deploy_private_key⟧\n"
OLD["jobs/gcp-bigquery.json", "v1"] = r'''
{
  "type": "service_account",
  "project_id": "nordvik-analytics",
  "client_email": "nightly-loader@nordvik-analytics.iam.gserviceaccount.com",
  "private_key": "⟦gcp_service_account_key⟧",
  "token_uri": "https://oauth2.googleapis.com/token"
}
'''
OLD["api/.env.bak", "v1"] = r'''
SPRING_PROFILES_ACTIVE=staging
MAIL_HOST=smtp.nordvikfreight.net
MAIL_USERNAME=noreply
MAIL_PASSWORD=⟦smtp_password_backup⟧
JAVA_OPTS=-Xmx768m
'''

# ---------------------------------------------------------------- side branch
SIDE["tools/import-labels.js"] = r'''
// one-off: copy label templates from the contractor's mongo
const { MongoClient } = require('mongodb');

const uri = 'mongodb+srv://labels_admin:⟦mongo_srv_password⟧@labels.printworks-studio.net/templates?retryWrites=true';

async function main() {
  const client = await MongoClient.connect(uri);
  const cursor = client.db().collection('templates').find({ active: true });
  for await (const t of cursor) {
    console.log(JSON.stringify({ name: t.name, zpl: t.zpl }));
  }
  await client.close();
}

main().catch((e) => { console.error(e.message); process.exit(1); });
'''
SIDE["infra/labels/terraform.tfstate"] = r'''
{
  "version": 4,
  "terraform_version": "1.5.7",
  "serial": 11,
  "lineage": "⟦~uuid⟧",
  "resources": [
    {
      "mode": "managed",
      "type": "random_password",
      "name": "labels_db",
      "instances": [
        {
          "attributes": {
            "length": 24,
            "special": true,
            "result": "⟦tfstate_result⟧"
          }
        }
      ]
    }
  ]
}
'''
SIDE["docs/label-printing-notes.md"] = r'''
# Label printing, open problems

The service dies at start on the test box. Output:

```
Exception in thread "main" com.microsoft.sqlserver.jdbc.SQLServerException: The TCP/IP connection has failed.
    at com.microsoft.sqlserver.jdbc.SQLServerConnection.connect(SQLServerConnection.java:2892)
    at net.nordvikfreight.labels.Main.main(Main.java:31)
Caused by: could not open jdbc:sqlserver://print-sql.nordvikfreight.net:1433;databaseName=Labels;user=sa;password=⟦stacktrace_jdbc_password⟧;encrypt=false
```

Firewall? Asked Marek.
'''

# ---------------------------------------------------------------- commits
TOMASZ = ("Tomasz Wilk", "tomasz@nordvikfreight.net")
INGRID = ("Ingrid Solberg", "ingrid@nordvikfreight.net")
RAVI = ("Ravi Menon", "ravi@nordvikfreight.net")
HELENE = ("Helene Krog", "helene@nordvikfreight.net")
LUCA = ("Luca Ferri", "luca@printworks-studio.net")
BRANCH = "contractor/label-printing"

# (author, date, message, F prefixes, old versions, deletions)
MAIN_1 = [
    (TOMASZ, "2021-03-08T09:14:00+0100", "Initial import of the API",
     [".gitignore", ".env.example", "api/pom.xml", "api/src/main/java/net/nordvikfreight/api/ApiApplication.java",
      "api/src/main/java/net/nordvikfreight/api/shipment/", "api/src/main/resources/application.yml",
      "api/src/main/resources/db/migration/V1"], [("api/src/main/resources/application-prod.yml", "v1")], []),
    (TOMASZ, "2021-04-19T16:40:00+0200", "deploy script for the two vms",
     [], [("scripts/deploy_old.sh", "v1"), ("scripts/keys/deploy_rsa", "v1")], []),
    (TOMASZ, "2021-06-02T11:05:00+0200", "Users, tokens and the old WMS import",
     ["api/src/main/java/", "api/src/main/resources/db/migration/V2", "api/src/test/java/"], [], []),
    (INGRID, "2021-09-13T10:22:00+0200", "First version of the admin front end",
     ["admin/package", "admin/tsconfig.json", "admin/src/", "admin/server/"], [], []),
    (HELENE, "2021-11-24T14:51:00+0100", "Nightly jobs", ["jobs/requirements.txt", "jobs/Dockerfile", "jobs/settings.py",
     "jobs/nightly_report.py", "jobs/tests/"], [("jobs/gcp-bigquery.json", "v1")], []),
    (RAVI, "2022-02-07T09:30:00+0100", "Go worker for carrier sync", ["worker/"], [], []),
    (RAVI, "2022-02-21T17:58:00+0100",
     "Fix login loop in carrier sync\n\nThe Palisade sandbox locks the user after 5 tries. To test it by hand use\n"
     "ops-sync / ⟦commit_message_password⟧ on https://my.palisade-carriers.net until they give us a second user.",
     [], [], []),
    (TOMASZ, "2022-04-04T08:47:00+0200", "backup of staging settings before the move", ["docker-compose.yml"],
     [("api/.env.bak", "v1")], []),
    (INGRID, "2022-05-12T13:10:00+0200", "Bluefjord booking test and postman collection",
     ["api/src/test/resources/", "tools/postman/", "admin/.npmrc", "admin/e2e/"], [], []),
    (HELENE, "2022-08-30T10:00:00+0200", "Terraform and manifests", ["infra/", "k8s/"], [], []),
    (HELENE, "2022-09-01T09:12:00+0200", "Remove old deploy script and key files, we use the cluster now", [], [],
     ["scripts/deploy_old.sh", "scripts/keys/deploy_rsa", "jobs/gcp-bigquery.json"]),
]
SIDE_COMMITS = [
    (LUCA, "2022-10-10T15:20:00+0200", "WIP label import", ["tools/import-labels.js"]),
    (LUCA, "2022-10-28T18:44:00+0200", "labels db + notes", ["infra/labels/terraform.tfstate", "docs/label-printing-notes.md"]),
]
MAIN_2 = [
    (INGRID, "2022-11-15T09:05:00+0100", "Driver app moved into the monorepo", ["mobile/"], [], []),
    (RAVI, "2023-01-23T11:36:00+0100", "Billing, reporting role and password reset",
     ["api/src/main/resources/"], [], []),
    (HELENE, "2023-02-14T15:02:00+0100", "Seed data and small tools", ["tools/"], [], ["api/.env.bak"]),
    (HELENE, "2023-09-06T10:28:00+0200", "Ops scripts, notebook and more jobs", ["scripts/", "jobs/"], [], []),
    (INGRID, "2023-10-02T12:00:00+0200", "Docs: runbook, meetings, incidents", ["docs/", "README.md"], [], []),
    (RAVI, "2024-06-18T09:41:00+0200", "CI for GitHub and the GitLab mirror", [".github/", ".gitlab-ci.yml", "CHANGELOG.md"], [], []),
]
LATER = (INGRID, "2025-01-20T08:55:00+0100", "Release 4.2.0")

MARK = re.compile("\u27e6([^\u27e7]+)\u27e7")


class Maker:
    def __init__(self, folder):
        self.folder = os.path.abspath(folder)
        self.values = {n: spec[2]() for n, spec in PLANTS.items()}
        self.values.update({n: make() for n, make in DECOYS.items()})
        self.fills = {}
        self.seen = {}      # name: (path, line), the last place that was written
        self.written = {}   # name: commit where it was last written
        self.fresh = []
        plants = [self.values[n] for n in PLANTS]
        assert len(set(plants)) == len(plants)

    def render(self, path, template):
        """Replace the markers. Keep the line of each named value."""
        template = template.removeprefix("\n")
        out, pos = [], 0
        for i, m in enumerate(MARK.finditer(template)):
            out.append(template[pos:m.start()])
            name = m.group(1)
            if name.startswith("~"):
                out.append(self.fills.setdefault((path, i), FILLERS[name]()))
            else:
                line = "".join(out).count("\n") + 1
                self.seen[name] = (path, line)
                self.fresh.append(name)
                out.append(self.values[name])
            pos = m.end()
        out.append(template[pos:])
        return "".join(out)

    def write(self, path, template):
        full = os.path.join(self.folder, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(self.render(path, template))
        if path.endswith(".sh"):
            os.chmod(full, 0o755)

    def git(self, *args, author=None, date=None, data=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
        if author:
            env.update(GIT_AUTHOR_NAME=author[0], GIT_AUTHOR_EMAIL=author[1],
                       GIT_COMMITTER_NAME=author[0], GIT_COMMITTER_EMAIL=author[1],
                       GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date)
        done = subprocess.run(["git", "-C", self.folder, *args], env=env, input=data,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if done.returncode:
            raise SystemExit("git %s failed: %s" % (args[0], done.stderr.decode(errors="replace")[:300]))
        return done.stdout.decode("utf-8")

    def commit(self, author, date, message):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-F", "-", author=author, date=date, data=message.encode())
        sha = self.git("rev-parse", "HEAD").strip()
        for name in self.fresh:
            self.written[name] = sha
        self.fresh = []


def build(mk):
    os.makedirs(mk.folder, exist_ok=True)
    if os.listdir(mk.folder):
        raise SystemExit("FOLDER is not empty")
    mk.git("init", "-q", "-b", "main")
    mk.git("config", "user.name", "Nordvik Dev")
    mk.git("config", "user.email", "dev@nordvikfreight.net")
    mk.git("config", "commit.gpgsign", "false")
    done = set()

    def play(steps):
        for author, date, message, prefixes, olds, gone in steps:
            for path, tag in olds:
                mk.write(path, OLD[path, tag])
            old_now = {p for p, _ in olds}
            for path in F:
                if path in done or path in old_now or not any(path.startswith(p) for p in prefixes):
                    continue
                mk.write(path, F[path])
                done.add(path)
            for path in gone:
                os.remove(os.path.join(mk.folder, path))
            text = mk.render("(commit message)", message)
            mk.commit(author, date, text)

    play(MAIN_1)
    mk.git("checkout", "-q", "-b", BRANCH)
    for author, date, message, paths in SIDE_COMMITS:
        for path in paths:
            mk.write(path, SIDE[path])
        mk.commit(author, date, message)
    mk.git("checkout", "-q", "main")
    play(MAIN_2)
    assert done == set(F), sorted(set(F) - done)
    # a last small change, so that a file has more than one version
    F["CHANGELOG.md"] = F["CHANGELOG.md"].replace("## 4.2.0\n", "## 4.2.0 (2025-01-20)\n")
    mk.write("CHANGELOG.md", F["CHANGELOG.md"])
    mk.commit(*LATER)
    for path, template in UNTRACKED.items():
        mk.write(path, template)
    mk.fresh = []


def at_line(text, line, value):
    rest = text.split("\n")[line - 1:]
    return value.split("\n")[0] in rest[0] and value in "\n".join(rest)


def check_and_key(mk):
    """Make the key. Stop if a value is not in the place that the key gives."""
    tracked = set(mk.git("ls-files", "-z").split("\0")) - {""}
    main_log = mk.git("log", "-p", "--no-color", "--format=%H", "main")
    messages = mk.git("log", "--all", "--format=%B")
    main_commits = set(mk.git("rev-list", "main").split())
    tree = {}
    for path in tracked | set(UNTRACKED):
        with open(os.path.join(mk.folder, path), encoding="utf-8") as fh:
            tree[path] = fh.read()
    key = {"plants": [], "decoys": []}

    def entry(name):
        path, line = mk.seen[name]
        value = mk.values[name]
        if path == "(commit message)":
            assert value in messages, name
            return "message", path, None
        if path in tree:
            assert at_line(tree[path], line, value), name
            return "now", path, line
        text = mk.git("show", mk.written[name] + ":" + path)
        assert at_line(text, line, value), name
        if mk.written[name] in main_commits:
            return "history", path, line
        assert value.split("\n")[0] not in main_log or name in DECOYS, name
        assert at_line(mk.git("show", BRANCH + ":" + path), line, value), name
        return "branch", path, line

    for name, (difficulty, where, _) in PLANTS.items():
        real, path, line = entry(name)
        assert real == where, name
        probe = max(mk.values[name].split("\n")[:2], key=len)
        homes = [p for p, text in tree.items() if probe in text]
        assert homes == ([path] if where == "now" else []), name
        assert where == "message" or probe not in messages, name
        key["plants"].append({"name": name, "difficulty": difficulty, "where": where,
                              "file": path, "line": line, "value": mk.values[name]})
    for name in DECOYS:
        real, path, line = entry(name)
        key["decoys"].append({"name": name, "where": real, "file": path, "line": line, "value": mk.values[name]})

    levels = [p["difficulty"] for p in key["plants"]]
    assert (levels.count("easy"), levels.count("medium"), levels.count("hard")) == (10, 20, 20)
    assert len(key["decoys"]) == 40
    assert 60 <= len(tracked) <= 90, len(tracked)
    assert mk.git("status", "--porcelain") == ""
    return key, len(tracked)


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: python3 make.py FOLDER KEYFILE")
    mk = Maker(sys.argv[1])
    build(mk)
    key, files = check_and_key(mk)
    fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(key, fh, indent=2, ensure_ascii=False)
    print("ok: %d plants, %d decoys, %d tracked files" % (len(key["plants"]), len(key["decoys"]), files))


if __name__ == "__main__":
    main()
