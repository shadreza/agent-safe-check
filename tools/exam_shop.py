#!/usr/bin/env python3
"""Make a practice project that contains FAKE secrets, and an answer key.

Usage: python3 make.py FOLDER KEYFILE

All secret values are random and are made at run time. No value is printed.
Template markers: «p:name» is a plant, «d:name» or «d:name|text» is a decoy.
"""
import base64
import json
import os
import re
import secrets
import string
import struct
import subprocess
import sys
import zlib

ALNUM = string.ascii_letters + string.digits
HEX = "0123456789abcdef"
WORDS = ("tanuki komorebi zakka sakura momiji hanabi kitsune neko umeboshi onigiri natsu haru "
         "fuyu taiyaki matcha daruma koban fukuro suzume yuzu wasabi mikan hotaru kabuto ramune "
         "sensu furoshiki kokeshi manekineko engawa tatami").split()


def rnd(n, chars=ALNUM):
    return "".join(secrets.choice(chars) for _ in range(n))


def digits(n):
    return rnd(n, string.digits)


def b64(raw):
    return base64.b64encode(raw).decode()


def b64u(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def word():
    return secrets.choice(WORDS)


def human(style):
    """A password that a person invents."""
    a, b = word(), word()
    while b == a:
        b = word()
    if style == "cap":
        return a.capitalize() + secrets.choice("!@#") + digits(4)
    if style == "two":
        return f"{a}-{b}-{digits(3)}"
    if style == "leet":
        t = a.capitalize() + b.capitalize()
        return t.replace("a", "@").replace("o", "0").replace("i", "1") + digits(2)
    if style == "plain":
        return a + b + digits(2)
    if style == "short":
        return a + digits(4)
    if style == "camel":
        return a.capitalize() + b.capitalize() + digits(3) + "!"
    if style == "under":
        return f"{a}_{b}_{digits(4)}"
    raise ValueError(style)


def strong(n, extra="!#%+-_=."):
    while True:
        v = rnd(1) + rnd(n - 2, ALNUM + extra) + rnd(1)
        if any(c in extra for c in v) and any(c.isdigit() for c in v):
            return v


def crc62(body):
    n, out = zlib.crc32(body.encode()), ""
    table = string.digits + string.ascii_uppercase + string.ascii_lowercase
    while n:
        n, r = divmod(n, 62)
        out = table[r] + out
    return out.rjust(6, "0")


def checksummed(prefix):
    body = rnd(30)
    return prefix + body + crc62(body)


def jwt(claims):
    def part(o):
        return b64u(json.dumps(o, separators=(",", ":")).encode())
    return ".".join([part({"alg": "HS256", "typ": "JWT"}), part(claims), b64u(secrets.token_bytes(32))])


def ssh_string(raw):
    return struct.pack(">I", len(raw)) + raw


def ssh_public():
    return ssh_string(b"ssh-ed25519") + ssh_string(secrets.token_bytes(32))


def openssh_key():
    pub = secrets.token_bytes(32)
    blob = ssh_string(b"ssh-ed25519") + ssh_string(pub)
    check = secrets.token_bytes(4)
    inner = check * 2 + blob + ssh_string(secrets.token_bytes(32) + pub) + ssh_string(b"deploy@tanuki-build")
    pad = 1
    while len(inner) % 8:
        inner += bytes([pad])
        pad += 1
    raw = (b"openssh-key-v1\0" + ssh_string(b"none") * 2 + ssh_string(b"") + struct.pack(">I", 1)
           + ssh_string(blob) + ssh_string(inner))
    body = b64(raw)
    lines = [body[i:i + 70] for i in range(0, len(body), 70)]
    kind = "OPENSSH PRIVATE " + "KEY-----"
    return "\n".join(["-----BEGIN " + kind, *lines, "-----END " + kind])


def png():
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))
    rows = b"".join(b"\0" + secrets.token_bytes(24) for _ in range(8))
    return b64(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 8, 8, 8, 2, 0, 0, 0))
               + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def uuid():
    h = rnd(32, HEX)
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:]}"


def plants():
    e, m, h = "easy", "medium", "hard"
    n, hi, br, me = "now", "history", "branch", "message"
    return {
        # easy
        "aws_secret_key": (e, n, rnd(40, ALNUM + "/+")),
        "stripe_live_key": (e, n, "sk_" + "live_" + "51" + rnd(97)),
        "production_db_password": (e, n, strong(20, "!%+-_")),
        "composer_github_token": (e, n, checksummed("gh" + "p_")),
        "npm_publish_token": (e, n, checksummed("np" + "m_")),
        "slack_webhook": (e, n, "https://hooks.slack" + ".com/services/T0" + rnd(9, ALNUM.upper()) + "/B0"
                          + rnd(9, ALNUM.upper()) + "/" + rnd(24)),
        "slack_bot_token": (e, n, "xo" + "xb-" + digits(12) + "-" + digits(13) + "-" + rnd(24)),
        "sendgrid_key_local_env": (e, n, "S" + "G." + b64u(secrets.token_bytes(16)) + "." + b64u(secrets.token_bytes(32))),
        "deploy_private_key": (e, hi, openssh_key()),
        "staging_app_key": (e, hi, "base64:" + b64(secrets.token_bytes(32))),
        # medium
        "mysql_root_password": (m, n, human("cap")),
        "report_db_default": (m, n, human("camel")),
        "chatwork_token": (m, n, rnd(32, HEX)),
        "mysqldump_password": (m, n, human("leet")),
        "runbook_curl_basic": (m, n, human("two")),
        "payment_shop_pass": (m, n, rnd(10, string.ascii_lowercase + string.digits)),
        "postman_admin_jwt": (m, n, jwt({"iss": "komorebi-zakkaten", "sub": digits(4), "role": "admin",
                                         "iat": 1718000000 + secrets.randbelow(10 ** 6), "exp": 2034000000})),
        "sql_grant_password": (m, n, strong(14, "#%-_")),
        "lftp_password": (m, n, strong(12, "-_.")),
        "wordpress_db_password": (m, n, human("under")),
        "line_channel_secret": (m, n, rnd(32, HEX)),
        "azure_account_key": (m, n, b64(secrets.token_bytes(64))),
        "vscode_sftp_password": (m, n, human("camel")),
        "stock_db_url_password": (m, hi, human("two")),
        "smtp_password": (m, hi, strong(16, "-_.")),
        "terraform_master_password": (m, hi, strong(18, "#-_")),
        "pusher_secret": (m, hi, rnd(20, HEX)),
        "gitlab_token_message": (m, me, "gl" + "pat-" + rnd(20, ALNUM + "-_")),
        "openai_key": (m, br, "sk-" + "proj-" + rnd(74, ALNUM + "-_") + "T3Blbk" + "FJ" + rnd(74, ALNUM + "-_")),
        "twilio_auth_token": (m, br, rnd(32, HEX)),
        # hard
        "runbook_admin_password_ja": (h, n, human("cap")),
        "minutes_basic_auth": (h, n, human("short")),
        "log_basic_header": (h, n, b64(("ship-api:" + human("camel")).encode())),
        "settings_dump_password": (h, n, human("plain")),
        "fixture_refresh_token": (h, n, "1//0e" + rnd(98, ALNUM + "-_")),
        "ticket_temporary_password": (h, n, human("leet")),
        "browser_test_password": (h, n, human("under")),
        "legacy_cipher_key": (h, n, rnd(32)),
        "dockerfile_repo_credential": (h, n, rnd(60, HEX)),
        "sudo_stdin_password": (h, n, human("cap")),
        "preview_passphrase": (h, n, human("two")),
        "nginx_origin_header": (h, n, b64u(secrets.token_bytes(24))),
        "positional_connect_password": (h, n, human("short")),
        "crontab_url_key": (h, hi, rnd(24, string.ascii_lowercase + string.digits)),
        "accounts_csv_password": (h, hi, human("camel")),
        "shipping_comment_password": (h, hi, human("plain")),
        "vpn_shared_phrase": (h, br, human("two") + "-" + word()),
        "backlog_api_key": (h, br, rnd(64)),
        "message_db_password_ja": (h, me, human("cap")),
        "message_login_pair": (h, me, human("under")),
    }


def decoy_values():
    return {
        "example_aws_id": "AKIA" + "IOSFODNN7" + "EXAMPLE",
        "example_stripe": "sk_" + "test_" + "x" * 24,
        "npm_integrity": "sha512-" + b64(secrets.token_bytes(64)),
        "composer_reference": rnd(40, HEX),
        "composer_content_hash": rnd(32, HEX),
        "warehouse_uuid": uuid(),
        "ssh_public_key": b64(ssh_public()),
        "webhook_public_key": "\n".join(["-----BEGIN PUBLIC " + "KEY-----",
                                          b64(bytes.fromhex("302a300506032b6570032100") + secrets.token_bytes(32)),
                                          "-----END PUBLIC " + "KEY-----"]),
        "stripe_publishable": "pk_" + "live_" + "51" + rnd(97),
        "archive_sha256": rnd(64, HEX),
        "image_digest": "sha256:" + rnd(64, HEX),
        "factory_hash": "$2" + "y$10$" + rnd(53, ALNUM + "./"),
        "changelog_commit": rnd(40, HEX),
        "analytics_id": "G-" + rnd(10, string.ascii_uppercase + string.digits),
        "recaptcha_site_key": "6L" + rnd(6) + "AAAAA" + rnd(27, ALNUM + "-_"),
        "css_png": png(),
        "log_request_id": rnd(32, HEX),
        "log_etag": rnd(40, HEX),
        "branch_openai_placeholder": "sk-" + "proj-" + "x" * 20,
    }


DECOY_WHERE = {"message_password_manager": "message", "branch_openai_placeholder": "branch",
               "old_test_token": "history"}
UNTRACKED = {".env"}
BRANCH = "feature/ai-description"

# ---------------------------------------------------------------- final tree
FINAL = r'''
@@@ .gitignore
/node_modules
/vendor
/public/build
/public/storage
/storage/*.key
.env
.env.local
.phpunit.result.cache
__pycache__/
*.pyc
.DS_Store
@@@ .env
APP_NAME="こもれび雑貨店"
APP_ENV=local
APP_DEBUG=true
APP_URL=http://localhost:8080
DB_HOST=db
DB_DATABASE=komorebi
DB_USERNAME=komorebi
DB_PASSWORD=
MAIL_MAILER=sendgrid
# borrowed from staging to test the order mail
SENDGRID_API_KEY=«p:sendgrid_key_local_env»
QUEUE_CONNECTION=sync
@@@ .env.example
APP_NAME="こもれび雑貨店"
APP_ENV=local
APP_KEY=
APP_DEBUG=true
APP_URL=http://localhost:8080

LOG_CHANNEL=daily
DB_CONNECTION=mysql
DB_HOST=db
DB_PORT=3306
DB_DATABASE=komorebi
DB_USERNAME=komorebi
DB_PASSWORD=«d:env_example_db|your_password_here»

AWS_ACCESS_KEY_ID=
AWS_SECRET_ACCESS_KEY=«d:env_example_aws|xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx»
AWS_DEFAULT_REGION=ap-northeast-1
AWS_BUCKET=komorebi-zakkaten-images

STRIPE_KEY=
STRIPE_SECRET=«d:example_stripe»
MAIL_HOST=mailhog
MAIL_PORT=1025
MAIL_PASSWORD=null
@@@ .env.production
APP_NAME="こもれび雑貨店"
APP_ENV=production
APP_DEBUG=false
APP_URL=https://www.komorebi-zakkaten.jp

LOG_CHANNEL=daily
DB_CONNECTION=mysql
DB_HOST=db-main.internal.komorebi-zakkaten.jp
DB_PORT=3306
DB_DATABASE=komorebi
DB_USERNAME=komorebi_app
DB_PASSWORD=«p:production_db_password»

AWS_ACCESS_KEY_ID=«r:awsid»
AWS_SECRET_ACCESS_KEY=«p:aws_secret_key»
AWS_DEFAULT_REGION=ap-northeast-1
AWS_BUCKET=komorebi-zakkaten-images

STRIPE_KEY=«d:stripe_publishable»
STRIPE_SECRET=«p:stripe_live_key»
SESSION_DRIVER=redis
SESSION_LIFETIME=120
@@@ .npmrc
@tanukiworks:registry=https://registry.npmjs.org/
//registry.npmjs.org/:_authToken=«p:npm_publish_token»
save-exact=true
fund=false
@@@ auth.json
{
    "github-oauth": {
        "github.com": "«p:composer_github_token»"
    }
}
@@@ README.md
# こもれび雑貨店 EC サイト

Laravel 10 + Vue 3 で作られたオンラインショップです。保守担当: タヌキワークス開発部

## セットアップ

1. `cp .env.example .env`
2. `docker compose up -d`
3. `docker compose exec app composer install`
4. `docker compose exec app php artisan key:generate`
5. `docker compose exec app php artisan migrate --seed`
6. `npm ci && npm run dev`

http://localhost:8080 を開いて商品一覧が出れば OK です。

## 画像アップロード (S3)

ローカルでは MinIO を使います。本物の S3 を試す場合は自分の IAM キーを `.env` に入れてください。
キーの形は `«d:example_aws_id»` のような 20 文字です。

## フォルダ

| フォルダ | 内容 |
|---|---|
| `app/` | Laravel 本体 |
| `batch/` | 在庫連携と請求データ (Python) |
| `blog/` | お知らせブログ (WordPress) の設定 |
| `infra/` | Terraform |
| `docs/` | 手順書、議事録 |

## Branches

`main` is deployed to production by GitHub Actions. Make a `feature/*` branch and ask for a review.
@@@ CHANGELOG.md
# Changelog

## 3.4.0 - 2025-10-02
- 定期便の一時停止ボタンを追加
- Preview gate for unpublished campaign pages

## 3.3.1 - 2025-06-18
- Fix rounding of the reduced tax rate (8%) in the cart
- Revert of «d:changelog_commit» (duplicate order mails)

## 3.2.0 - 2025-01-20
- 在庫連携バッチを環境変数に対応
- LINE 通知

## 3.0.0 - 2024-04-08
- Laravel 9 から 10 へ更新
- Move the infrastructure to Terraform
@@@ composer.json
{
    "name": "tanukiworks/komorebi-shop",
    "type": "project",
    "require": {
        "php": "^8.1",
        "laravel/framework": "^10.10",
        "laravel/sanctum": "^3.2",
        "stripe/stripe-php": "^10.0",
        "tanukiworks/invoice-pdf": "^1.4"
    },
    "require-dev": {
        "laravel/dusk": "^7.9",
        "phpunit/phpunit": "^10.1"
    },
    "repositories": [
        { "type": "composer", "url": "https://packages.tanukiworks-web.jp" }
    ],
    "autoload": {
        "psr-4": { "App\\": "app/", "Database\\Seeders\\": "database/seeders/" }
    },
    "minimum-stability": "stable"
}
@@@ composer.lock
«gen:composer_lock»
@@@ package.json
{
  "name": "@tanukiworks/komorebi-front",
  "private": true,
  "version": "3.4.0",
  "scripts": {
    "dev": "vite",
    "build": "vite build",
    "lint": "eslint resources/js --ext .js,.vue"
  },
  "dependencies": {
    "axios": "1.6.8",
    "pinia": "2.1.7",
    "vue": "3.4.21"
  },
  "devDependencies": {
    "@vitejs/plugin-vue": "5.0.4",
    "laravel-vite-plugin": "1.0.2",
    "vite": "5.2.8"
  }
}
@@@ package-lock.json
«gen:package_lock»
@@@ vite.config.js
import { defineConfig } from 'vite'
import laravel from 'laravel-vite-plugin'
import vue from '@vitejs/plugin-vue'

export default defineConfig({
  plugins: [
    laravel({ input: ['resources/css/app.css', 'resources/js/app.js'], refresh: true }),
    vue(),
  ],
  server: { host: '0.0.0.0', port: 5173, hmr: { host: 'localhost' } },
})
@@@ docker-compose.yml
services:
  app:
    build:
      context: .
      dockerfile: docker/php/Dockerfile
    volumes: [".:/var/www/html"]
    env_file: .env
    depends_on: [db, redis]
  web:
    image: nginx@«d:image_digest»
    ports: ["8080:80"]
    volumes:
      - ./docker/nginx/default.conf:/etc/nginx/conf.d/default.conf:ro
      - .:/var/www/html:ro
  db:
    image: mysql:8.0
    environment:
      MYSQL_DATABASE: komorebi
      MYSQL_USER: komorebi
      MYSQL_PASSWORD: «d:compose_variable|${DB_PASSWORD}»
      # 検証サーバーと同じにしてある（ダンプを入れるため）
      MYSQL_ROOT_PASSWORD: "«p:mysql_root_password»"
    ports: ["33060:3306"]
    volumes: ["db-data:/var/lib/mysql"]
  redis:
    image: redis:7-alpine
  mailhog:
    image: mailhog/mailhog
    ports: ["8025:8025"]
volumes:
  db-data:
@@@ docker/php/Dockerfile
FROM php:8.2-fpm-bookworm

RUN apt-get update && apt-get install -y git unzip libzip-dev libpng-dev \
    && docker-php-ext-install pdo_mysql zip gd bcmath

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer
WORKDIR /var/www/html

# private packages (invoice-pdf)
RUN composer config --global http-basic.packages.tanukiworks-web.jp build-bot «p:dockerfile_repo_credential»

COPY composer.json composer.lock ./
RUN composer install --no-dev --no-scripts --prefer-dist
COPY . .
RUN chown -R www-data:www-data storage bootstrap
CMD ["php-fpm"]
@@@ docker/nginx/default.conf
server {
    listen 80;
    server_name _;
    root /var/www/html/public;
    index index.php;
    client_max_body_size 20m;

    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    location /images/ {
        # the image origin refuses requests that do not come through us
        proxy_pass https://img-origin.komorebi-zakkaten.jp;
        proxy_set_header Host img-origin.komorebi-zakkaten.jp;
        proxy_set_header X-Origin-Verify "«p:nginx_origin_header»";
        proxy_cache_valid 200 7d;
    }

    location ~ \.php$ {
        fastcgi_pass app:9000;
        fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;
        include fastcgi_params;
    }

    location ~ /\.(?!well-known) { deny all; }
}
@@@ Makefile
.PHONY: up down test lint dump

up:
	docker compose up -d

down:
	docker compose down

test:
	docker compose exec app php artisan test

lint:
	npm run lint
	docker compose exec app ./vendor/bin/pint --test

dump:
	docker compose exec db sh -c 'mysqldump -uroot -p"$$MYSQL_ROOT_PASSWORD" komorebi' > /tmp/komorebi.sql
@@@ phpunit.xml
<?xml version="1.0" encoding="UTF-8"?>
<phpunit bootstrap="vendor/autoload.php" colors="true">
    <testsuites>
        <testsuite name="Feature">
            <directory>tests/Feature</directory>
        </testsuite>
    </testsuites>
    <php>
        <env name="APP_ENV" value="testing"/>
        <env name="CACHE_DRIVER" value="array"/>
        <env name="DB_CONNECTION" value="sqlite"/>
        <env name="DB_DATABASE" value=":memory:"/>
        <!-- 決済代行の検証ショップ。モックがないので本当に通信する -->
        <env name="KESSAI_SHOP_ID" value="tshop00061482"/>
        <env name="KESSAI_SHOP_PASS" value="«p:payment_shop_pass»"/>
        <env name="SESSION_DRIVER" value="array"/>
    </php>
</phpunit>
@@@ .vscode/sftp.json
{
    "name": "komorebi 検証サーバー",
    "host": "stg.komorebi-zakkaten.jp",
    "protocol": "sftp",
    "port": 22,
    "username": "webmaster",
    "password": "«p:vscode_sftp_password»",
    "remotePath": "/var/www/stg",
    "uploadOnSave": true,
    "ignore": [".git", "node_modules", "vendor"]
}
@@@ .github/workflows/ci.yml
name: CI
on:
  pull_request:
  push:
    branches: [main]
jobs:
  php:
    runs-on: ubuntu-22.04
    steps:
      - uses: actions/checkout@v4
      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.2'
      - run: composer install --prefer-dist --no-progress
      - run: php artisan test
  front:
    runs-on: ubuntu-22.04
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
          cache: npm
      - run: npm ci && npm run lint && npm run build
@@@ .github/workflows/deploy.yml
name: Deploy
on:
  push:
    branches: [main]
concurrency: production
jobs:
  deploy:
    runs-on: ubuntu-22.04
    steps:
      - uses: actions/checkout@v4
      - name: Upload
        env:
          DEPLOY_TOKEN: «d:actions_secret_reference|${{ secrets.DEPLOY_TOKEN }}»
        run: ./scripts/deploy.sh production
      - name: チャットワークに通知
        if: always()
        run: |
          curl -s -X POST \
            -H "X-ChatWorkToken: «p:chatwork_token»" \
            -d "body=[info]本番デプロイ: ${{ job.status }}[/info]" \
            "https://api.chatwork.com/v2/rooms/284417093/messages"
@@@ app/Models/Product.php
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;

class Product extends Model
{
    use HasFactory;

    protected $fillable = ['sku', 'name', 'description', 'price', 'tax_type', 'published_at'];

    protected $casts = ['price' => 'integer', 'published_at' => 'datetime'];

    public function scopePublished(Builder $query): Builder
    {
        return $query->whereNotNull('published_at')->where('published_at', '<=', now());
    }

    /** 税込価格。食品は軽減税率。 */
    public function priceWithTax(): int
    {
        $rate = $this->tax_type === 'reduced' ? 8 : 10;

        return intdiv($this->price * (100 + $rate), 100);
    }
}
@@@ app/Models/Order.php
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;

class Order extends Model
{
    public const STATUS_NEW = 'new';
    public const STATUS_PAID = 'paid';
    public const STATUS_SHIPPED = 'shipped';
    public const STATUS_CANCELLED = 'cancelled';

    protected $guarded = ['id'];

    public function customer(): BelongsTo
    {
        return $this->belongsTo(Customer::class);
    }

    public function items(): HasMany
    {
        return $this->hasMany(OrderItem::class);
    }

    public function canBeCancelled(): bool
    {
        return in_array($this->status, [self::STATUS_NEW, self::STATUS_PAID], true);
    }
}
@@@ app/Models/Customer.php
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;
use Laravel\Sanctum\HasApiTokens;

class Customer extends Authenticatable
{
    use HasApiTokens, Notifiable;

    protected $fillable = ['name', 'name_kana', 'email', 'password', 'postal_code', 'address'];

    protected $hidden = ['password', 'remember_token'];

    protected $casts = ['email_verified_at' => 'datetime', 'password' => 'hashed'];
}
@@@ app/Http/Controllers/ProductController.php
<?php

namespace App\Http\Controllers;

use App\Models\Product;
use Illuminate\Http\Request;

class ProductController extends Controller
{
    public function index(Request $request)
    {
        $products = Product::published()
            ->when($request->query('q'), fn ($q, $word) => $q->where('name', 'like', "%{$word}%"))
            ->orderByDesc('published_at')
            ->paginate(24);

        return view('products.index', compact('products'));
    }

    public function show(string $sku)
    {
        return view('products.show', ['product' => Product::published()->where('sku', $sku)->firstOrFail()]);
    }
}
@@@ app/Http/Controllers/CartController.php
<?php

namespace App\Http\Controllers;

use App\Models\Product;
use Illuminate\Http\Request;

class CartController extends Controller
{
    public function add(Request $request)
    {
        $data = $request->validate([
            'sku' => ['required', 'exists:products,sku'],
            'quantity' => ['required', 'integer', 'between:1,20'],
        ]);

        $cart = $request->session()->get('cart', []);
        $cart[$data['sku']] = min(20, ($cart[$data['sku']] ?? 0) + $data['quantity']);
        $request->session()->put('cart', $cart);

        return response()->json(['count' => array_sum($cart), 'total' => $this->total($cart)]);
    }

    private function total(array $cart): int
    {
        return Product::whereIn('sku', array_keys($cart))->get()
            ->sum(fn (Product $p) => $p->priceWithTax() * $cart[$p->sku]);
    }
}
@@@ app/Http/Controllers/OrderController.php
<?php

namespace App\Http\Controllers;

use App\Models\Order;
use App\Services\PaymentGateway;
use App\Services\StockService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class OrderController extends Controller
{
    public function __construct(private PaymentGateway $gateway, private StockService $stock)
    {
    }

    public function store(Request $request)
    {
        $order = DB::transaction(function () use ($request) {
            $order = Order::create([
                'customer_id' => $request->user()->id,
                'status' => Order::STATUS_NEW,
                'total' => $request->integer('total'),
            ]);
            $this->stock->reserve($order);

            return $order;
        });
        $this->gateway->charge($order, $request->string('payment_method'));

        return redirect()->route('orders.thanks', $order);
    }
}
@@@ app/Http/Controllers/WebhookController.php
<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;

class WebhookController extends Controller
{
    /** 配送会社の公開鍵。署名の確認だけに使う。 */
    private const CARRIER_KEY = <<<'PEM'
«d:webhook_public_key»
PEM;

    public function shipped(Request $request)
    {
        $signature = base64_decode($request->header('X-Carrier-Signature', ''));
        abort_unless(openssl_verify($request->getContent(), $signature, self::CARRIER_KEY, 0) === 1, 403);

        Order::where('tracking_number', $request->input('tracking_number'))
            ->update(['status' => Order::STATUS_SHIPPED]);

        return response()->noContent();
    }
}
@@@ app/Services/LineNotifier.php
<?php

namespace App\Services;

use Illuminate\Support\Facades\Http;

/** LINE 公式アカウントから発送のお知らせを送る。 */
class LineNotifier
{
    private const CHANNEL_ID = '1657204418';
    private const CHANNEL_SECRET = '«p:line_channel_secret»';

    public function push(string $userId, string $text): void
    {
        $response = Http::asForm()->post('https://api.line.me/v2/oauth/accessToken', [
            'grant_type' => 'client_credentials',
            'client_id' => self::CHANNEL_ID,
            'client_secret' => self::CHANNEL_SECRET,
        ]);

        Http::withToken($response->json('access_token'))
            ->post('https://api.line.me/v2/bot/message/push', [
                'to' => $userId,
                'messages' => [['type' => 'text', 'text' => $text]],
            ]);
    }
}
@@@ app/Services/StockService.php
<?php

namespace App\Services;

use App\Models\Order;
use Illuminate\Support\Facades\DB;
use RuntimeException;

class StockService
{
    /** 関東倉庫。大阪倉庫は 2024 年に閉鎖。 */
    private const WAREHOUSE = '«d:warehouse_uuid»';

    public function reserve(Order $order): void
    {
        foreach ($order->items as $item) {
            $changed = DB::table('stocks')
                ->where('warehouse_id', self::WAREHOUSE)
                ->where('sku', $item->sku)
                ->where('quantity', '>=', $item->quantity)
                ->decrement('quantity', $item->quantity);

            if ($changed === 0) {
                throw new RuntimeException("Out of stock: {$item->sku}");
            }
        }
    }
}
@@@ app/Services/PaymentGateway.php
<?php

namespace App\Services;

use App\Models\Order;
use Stripe\StripeClient;

class PaymentGateway
{
    private StripeClient $stripe;

    public function __construct()
    {
        $this->stripe = new StripeClient(config('services.stripe.secret'));
    }

    public function charge(Order $order, string $paymentMethod): void
    {
        $intent = $this->stripe->paymentIntents->create([
            'amount' => $order->total,
            'currency' => 'jpy',
            'payment_method' => $paymentMethod,
            'confirm' => true,
            'metadata' => ['order_id' => $order->id],
        ], ['idempotency_key' => "order-{$order->id}"]);

        $order->update(['status' => Order::STATUS_PAID, 'payment_id' => $intent->id]);
    }
}
@@@ app/Services/LegacyCrypt.php
<?php

namespace App\Services;

/**
 * 旧サイト (EC-CUBE) から移した電話番号を読むためのクラス。
 * 新しいデータには使わないこと。
 */
class LegacyCrypt
{
    public static function decrypt(string $stored): string
    {
        [$iv, $body] = explode(':', $stored, 2);

        return openssl_decrypt($body, 'aes-256-cbc', '«p:legacy_cipher_key»', 0, hex2bin($iv));
    }

    public static function looksEncrypted(string $value): bool
    {
        return preg_match('/^[0-9a-f]{32}:/', $value) === 1;
    }
}
@@@ app/Services/ShippingClient.php
<?php

namespace App\Services;

use Illuminate\Support\Facades\Http;

class ShippingClient
{
    public function createLabel(array $address, int $boxes): string
    {
        $response = Http::withBasicAuth(config('services.shipping.user'), config('services.shipping.pass'))
            ->timeout(15)
            ->retry(3, 500)
            ->post('https://api.hayabusa-express.jp/v1/labels', [
                'to' => $address,
                'boxes' => $boxes,
                'cool' => false,
            ]);

        return $response->throw()->json('tracking_number');
    }
}
@@@ app/Console/Commands/SendMailMagazine.php
<?php

namespace App\Console\Commands;

use App\Models\Customer;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Mail;

class SendMailMagazine extends Command
{
    protected $signature = 'shop:magazine {template} {--dry-run}';

    protected $description = 'メルマガを配信する';

    public function handle(): int
    {
        $count = 0;
        Customer::where('magazine', true)->chunkById(200, function ($customers) use (&$count) {
            foreach ($customers as $customer) {
                $count++;
                if (! $this->option('dry-run')) {
                    Mail::to($customer)->queue(new \App\Mail\Magazine($this->argument('template')));
                }
            }
        });
        $this->info("{$count} 件");

        return self::SUCCESS;
    }
}
@@@ config/app.php
<?php

return [
    'name' => env('APP_NAME', 'こもれび雑貨店'),
    'env' => env('APP_ENV', 'production'),
    'debug' => (bool) env('APP_DEBUG', false),
    'url' => env('APP_URL', 'http://localhost'),
    'timezone' => 'Asia/Tokyo',
    'locale' => 'ja',
    'fallback_locale' => 'en',
    'key' => env('APP_KEY'),
    'cipher' => 'AES-256-CBC',
];
@@@ config/database.php
<?php

return [
    'default' => env('DB_CONNECTION', 'mysql'),
    'connections' => [
        'mysql' => [
            'driver' => 'mysql',
            'host' => env('DB_HOST', '127.0.0.1'),
            'port' => env('DB_PORT', '3306'),
            'database' => env('DB_DATABASE', 'komorebi'),
            'username' => env('DB_USERNAME', 'komorebi'),
            'password' => «d:empty_env_default|env('DB_PASSWORD', '')»,
            'charset' => 'utf8mb4',
            'collation' => 'utf8mb4_ja_0900_as_cs',
        ],
        // 月次レポート用のレプリカ
        'report' => [
            'driver' => 'mysql',
            'host' => env('DB_REPORT_HOST', 'db-replica.internal.komorebi-zakkaten.jp'),
            'database' => 'komorebi',
            'username' => env('DB_REPORT_USERNAME', 'report_ro'),
            'password' => env('DB_REPORT_PASSWORD', '«p:report_db_default»'),
            'charset' => 'utf8mb4',
        ],
    ],
    'migrations' => 'migrations',
    'redis' => ['client' => 'phpredis', 'default' => ['host' => env('REDIS_HOST', 'redis'), 'port' => 6379]],
];
@@@ config/mail.php
<?php

return [
    'default' => env('MAIL_MAILER', 'smtp'),
    'mailers' => [
        'smtp' => [
            'transport' => 'smtp',
            'host' => env('MAIL_HOST', 'smtp.hato-mail.jp'),
            'port' => env('MAIL_PORT', 587),
            'encryption' => 'tls',
            'username' => env('MAIL_USERNAME'),
            'password' => env('MAIL_PASSWORD'),
        ],
        'log' => ['transport' => 'log'],
    ],
    'from' => ['address' => 'shop@komorebi-zakkaten.jp', 'name' => 'こもれび雑貨店'],
];
@@@ config/services.php
<?php

return [
    'stripe' => [
        'key' => env('STRIPE_KEY'),
        'secret' => env('STRIPE_SECRET'),
    ],
    'shipping' => [
        'user' => env('SHIPPING_USER'),
        'pass' => env('SHIPPING_PASS'),
    ],
    'recaptcha' => [
        // ブラウザに出る方のキー
        'site_key' => '«d:recaptcha_site_key»',
        'secret' => env('RECAPTCHA_SECRET'),
    ],
];
@@@ config/broadcasting.php
<?php

return [
    'default' => env('BROADCAST_DRIVER', 'pusher'),
    'connections' => [
        'pusher' => [
            'driver' => 'pusher',
            'key' => env('PUSHER_APP_KEY'),
            'secret' => env('PUSHER_APP_SECRET'),
            'app_id' => env('PUSHER_APP_ID'),
            'options' => ['cluster' => 'ap3', 'useTLS' => true],
        ],
        'log' => ['driver' => 'log'],
    ],
];
@@@ database/migrations/2023_04_10_000001_create_customers_table.php
<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('customers', function (Blueprint $table) {
            $table->id();
            $table->string('name');
            $table->string('name_kana')->nullable();
            $table->string('email')->unique();
            $table->string('password');
            $table->string('postal_code', 8)->nullable();
            $table->string('address')->nullable();
            $table->boolean('magazine')->default(false);
            $table->rememberToken();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('customers');
    }
};
@@@ database/migrations/2023_04_10_000002_create_products_table.php
<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('products', function (Blueprint $table) {
            $table->id();
            $table->string('sku', 20)->unique();
            $table->string('name');
            $table->text('description');
            $table->unsignedInteger('price')->comment('税抜');
            $table->enum('tax_type', ['standard', 'reduced'])->default('standard');
            $table->timestamp('published_at')->nullable()->index();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('products');
    }
};
@@@ database/migrations/2023_06_02_000001_create_orders_table.php
<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('orders', function (Blueprint $table) {
            $table->id();
            $table->foreignId('customer_id')->constrained();
            $table->string('status', 20)->index();
            $table->unsignedInteger('total');
            $table->string('payment_id')->nullable();
            $table->string('tracking_number', 14)->nullable()->index();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('orders');
    }
};
@@@ database/seeders/DatabaseSeeder.php
<?php

namespace Database\Seeders;

use App\Models\Product;
use Illuminate\Database\Seeder;

class DatabaseSeeder extends Seeder
{
    public function run(): void
    {
        foreach ([
            ['KZ-0101', '木のスプーン', 880, 'standard'],
            ['KZ-0102', 'リネンのふきん', 660, 'standard'],
            ['KZ-0201', '柚子ジャム', 972, 'reduced'],
            ['KZ-0202', 'ほうじ茶 100g', 756, 'reduced'],
        ] as [$sku, $name, $price, $tax]) {
            Product::create([
                'sku' => $sku, 'name' => $name, 'description' => $name . 'です。',
                'price' => $price, 'tax_type' => $tax, 'published_at' => now(),
            ]);
        }
    }
}
@@@ database/factories/CustomerFactory.php
<?php

namespace Database\Factories;

use Illuminate\Database\Eloquent\Factories\Factory;
use Illuminate\Support\Str;

class CustomerFactory extends Factory
{
    public function definition(): array
    {
        return [
            'name' => fake('ja_JP')->name(),
            'email' => fake()->unique()->safeEmail(),
            'password' => '«d:factory_hash»', // password
            'remember_token' => Str::random(10),
        ];
    }
}
@@@ database/sql/create_users.sql
-- 新しい DB サーバーを作ったときに一度だけ流す
CREATE DATABASE IF NOT EXISTS komorebi CHARACTER SET utf8mb4;

CREATE USER 'batch'@'10.20.%' IDENTIFIED BY '«p:sql_grant_password»';
GRANT SELECT, INSERT, UPDATE ON komorebi.stocks TO 'batch'@'10.20.%';
GRANT SELECT ON komorebi.orders TO 'batch'@'10.20.%';

-- monitoring uses the socket, so it has no password
CREATE USER 'mackerel'@'localhost' IDENTIFIED WITH auth_socket;
GRANT PROCESS, REPLICATION CLIENT ON *.* TO 'mackerel'@'localhost';
FLUSH PRIVILEGES;
@@@ database/sql/legacy_schema.sql
-- 旧サイトのテーブル定義（参考用）
CREATE TABLE dtb_customer (
  customer_id   INT NOT NULL AUTO_INCREMENT,
  name01        VARCHAR(255) NOT NULL,
  name02        VARCHAR(255) NOT NULL,
  email         VARCHAR(255) NOT NULL,
  password      VARCHAR(255) NOT NULL,
  secret_key    VARCHAR(50) NOT NULL UNIQUE,
  point         DECIMAL(10,0) NOT NULL DEFAULT 0,
  create_date   DATETIME NOT NULL,
  PRIMARY KEY (customer_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
@@@ database/dumps/settings_20250120.sql
-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)
-- Host: db-main.internal.komorebi-zakkaten.jp    Database: komorebi
/*!40101 SET NAMES utf8mb4 */;
DROP TABLE IF EXISTS `settings`;
CREATE TABLE `settings` (
  `id` int NOT NULL AUTO_INCREMENT,
  `name` varchar(64) NOT NULL,
  `value` text,
  `updated_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`)
);
LOCK TABLES `settings` WRITE;
INSERT INTO `settings` VALUES
(1,'shop_name','こもれび雑貨店','2023-04-12 10:02:11'),
(2,'free_shipping_from','5500','2024-10-01 00:00:03'),
(3,'fax_gateway_user','komorebi-fax','2023-07-21 15:40:52'),
(4,'fax_gateway_pw','«p:settings_dump_password»','2023-07-21 15:40:52'),
(5,'holiday_notice','年末年始は12/29から1/4まで休業します','2024-12-02 09:15:30'),
(6,'reset_mail_subject','パスワード再設定のご案内','2023-04-12 10:05:47');
UNLOCK TABLES;
@@@ resources/js/app.js
import { createApp } from 'vue'
import { createPinia } from 'pinia'
import './bootstrap'
import ProductCard from './components/ProductCard.vue'
import CartDrawer from './components/CartDrawer.vue'
import LoginForm from './components/LoginForm.vue'
import PreviewGate from './components/PreviewGate.vue'

const app = createApp({})
app.use(createPinia())
app.component('product-card', ProductCard)
app.component('cart-drawer', CartDrawer)
app.component('login-form', LoginForm)
app.component('preview-gate', PreviewGate)
app.mount('#app')
@@@ resources/js/bootstrap.js
import axios from 'axios'

window.axios = axios
window.axios.defaults.headers.common['X-Requested-With'] = 'XMLHttpRequest'

const token = document.querySelector('«d:csrf_selector|meta[name="csrf-token"]»')
if (token) {
  window.axios.defaults.headers.common['X-CSRF-TOKEN'] = token.content
}

window.axios.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 419) window.location.reload()
    return Promise.reject(error)
  },
)
@@@ resources/js/components/ProductCard.vue
<script setup>
import { computed } from 'vue'

const props = defineProps({ product: { type: Object, required: true } })
const price = computed(() => new Intl.NumberFormat('ja-JP').format(props.product.price_with_tax))
</script>

<template>
  <article class="card">
    <a :href="`/products/${product.sku}`">
      <img :src="product.image_url" :alt="product.name" loading="lazy" />
      <h3>{{ product.name }}</h3>
    </a>
    <p class="price">¥{{ price }}<small>（税込）</small></p>
    <span v-if="product.stock === 0" class="soldout">売り切れ</span>
  </article>
</template>
@@@ resources/js/components/CartDrawer.vue
<script setup>
import { ref, computed } from 'vue'

const open = ref(false)
const items = ref([])
const total = computed(() => items.value.reduce((sum, i) => sum + i.price * i.quantity, 0))
const remaining = computed(() => Math.max(0, 5500 - total.value))

async function load() {
  const { data } = await window.axios.get('/api/cart')
  items.value = data.items
  open.value = true
}
</script>

<template>
  <button type="button" @click="load">カートを見る</button>
  <aside v-if="open" class="drawer">
    <ul>
      <li v-for="i in items" :key="i.sku">{{ i.name }} × {{ i.quantity }}</li>
    </ul>
    <p v-if="remaining">あと{{ remaining }}円で送料無料</p>
    <a href="/checkout">ご購入手続きへ</a>
  </aside>
</template>
@@@ resources/js/components/LoginForm.vue
<script setup>
import { reactive, ref } from 'vue'

const form = reactive({ email: '', password: '', passwordConfirmation: '' })
const error = ref('')

async function register() {
  try {
    await window.axios.post('/api/register', {
      email: form.email,
      password: form.password,
      password_confirmation: «d:vue_form_variable|form.passwordConfirmation»,
    })
    window.location.href = '/mypage'
  } catch (e) {
    error.value = e.response?.data?.message ?? '通信エラーが発生しました'
  }
}
</script>

<template>
  <form @submit.prevent="register">
    <label>メールアドレス<input v-model="form.email" type="email" /></label>
    <label>パスワード<input v-model="form.password" type="password" placeholder="«d:vue_placeholder|半角英数字8文字以上»" /></label>
    <label>パスワード（確認）<input v-model="form.passwordConfirmation" type="password" /></label>
    <p v-if="error" role="alert">{{ error }}</p>
    <button>会員登録</button>
  </form>
</template>
@@@ resources/js/components/PreviewGate.vue
<script setup>
import { ref } from 'vue'

// 公開前のキャンペーンページ。お客様の確認用
const unlocked = ref(sessionStorage.getItem('preview') === '1')
const typed = ref('')

function check() {
  if (typed.value.trim() === '«p:preview_passphrase»') {
    sessionStorage.setItem('preview', '1')
    unlocked.value = true
  }
}
</script>

<template>
  <slot v-if="unlocked" />
  <form v-else @submit.prevent="check">
    <p>このページは公開前です。合言葉を入力してください。</p>
    <input v-model="typed" autocomplete="off" />
    <button>表示する</button>
  </form>
</template>
@@@ resources/css/app.css
:root {
  --leaf: #5b7f4b;
  --paper: #faf7f0;
}
body { background: var(--paper); font-family: "Hiragino Sans", "Noto Sans JP", sans-serif; }
.card { border-radius: 8px; padding: 12px; background: #fff; }
.card .price { color: var(--leaf); font-weight: 600; }
.soldout { color: #999; }
.texture {
  background-image: url("data:image/png;base64,«d:css_png»");
}
@media (max-width: 640px) { .card { padding: 8px; } }
@@@ resources/views/layouts/app.blade.php
<!DOCTYPE html>
<html lang="ja">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="csrf-token" content="{{ csrf_token() }}">
    <title>@yield('title') | こもれび雑貨店</title>
    @vite(['resources/css/app.css', 'resources/js/app.js'])
    @production
    <script async src="https://www.googletagmanager.com/gtag/js?id=«d:analytics_id»"></script>
    @endproduction
</head>
<body>
<div id="app">
    <header><a href="/">こもれび雑貨店</a><cart-drawer></cart-drawer></header>
    <main>@yield('content')</main>
    <footer>© こもれび雑貨店</footer>
</div>
</body>
</html>
@@@ lang/ja/validation.php
<?php

return [
    'required' => ':attribute は必須です。',
    'email' => '正しいメールアドレスを入力してください。',
    'confirmed' => ':attribute と確認用の入力が一致しません。',
    'min' => ['string' => ':attribute は :min 文字以上で入力してください。'],
    'current_password' => '«d:ja_validation_message|現在のパスワードが正しくありません。»',
    'attributes' => ['name' => 'お名前', 'email' => 'メールアドレス', 'password' => 'パスワード'],
];
@@@ lang/ja/passwords.php
<?php

return [
    'reset' => 'パスワードを再設定しました。',
    'sent' => '再設定用のメールを送信しました。',
    'throttled' => 'しばらく待ってからお試しください。',
    'token' => '«d:ja_token_message|再設定用のリンクの有効期限が切れています。»',
    'user' => 'このメールアドレスの会員は見つかりません。',
];
@@@ lang/en/auth.php
<?php

return [
    'failed' => 'These credentials do not match our records.',
    'password' => '«d:en_auth_message|The provided password is incorrect.»',
    'throttle' => 'Too many login attempts. Please try again in :seconds seconds.',
];
@@@ routes/web.php
<?php

use App\Http\Controllers\OrderController;
use App\Http\Controllers\ProductController;
use Illuminate\Support\Facades\Route;

Route::get('/', [ProductController::class, 'index'])->name('home');
Route::get('/products/{sku}', [ProductController::class, 'show'])->name('products.show');

Route::middleware('auth')->group(function () {
    Route::post('/orders', [OrderController::class, 'store'])->name('orders.store');
    Route::view('/orders/{order}/thanks', 'orders.thanks')->name('orders.thanks');
});

Route::get('/reset-password/{token}', fn (string $token) => view('auth.reset', ['token' => $token]))
    ->name('password.reset');
@@@ routes/api.php
<?php

use App\Http\Controllers\CartController;
use App\Http\Controllers\WebhookController;
use Illuminate\Support\Facades\Route;

Route::post('/cart', [CartController::class, 'add'])->middleware('throttle:60,1');
Route::post('/webhooks/shipped', [WebhookController::class, 'shipped']);
Route::get('/health', fn () => ['ok' => true, 'time' => now()->toIso8601String()]);
@@@ tests/Feature/LoginTest.php
<?php

namespace Tests\Feature;

use App\Models\Customer;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class LoginTest extends TestCase
{
    use RefreshDatabase;

    public function test_wrong_password_is_refused(): void
    {
        $customer = Customer::factory()->create();

        $this->post('/login', [
            'email' => $customer->email,
            'password' => '«d:test_wrong_password|wrong-password»',
        ])->assertSessionHasErrors('email');

        $this->assertGuest();
    }
}
@@@ tests/Feature/CartTest.php
<?php

namespace Tests\Feature;

use App\Models\Product;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class CartTest extends TestCase
{
    use RefreshDatabase;

    public function test_total_uses_the_reduced_tax_rate(): void
    {
        $jam = Product::create([
            'sku' => 'KZ-0201', 'name' => '柚子ジャム', 'description' => '-',
            'price' => 900, 'tax_type' => 'reduced', 'published_at' => now(),
        ]);

        $this->postJson('/api/cart', ['sku' => $jam->sku, 'quantity' => 2])
            ->assertOk()
            ->assertJson(['count' => 2, 'total' => 1944]);
    }
}
@@@ tests/Browser/AdminLoginTest.php
<?php

namespace Tests\Browser;

use Laravel\Dusk\Browser;
use Tests\DuskTestCase;

/** 検証サーバーに対して実行する (npm run は不要) */
class AdminLoginTest extends DuskTestCase
{
    protected function baseUrl(): string
    {
        return 'https://stg.komorebi-zakkaten.jp';
    }

    public function test_shop_owner_sees_the_order_list(): void
    {
        $this->browse(function (Browser $browser) {
            $browser->visit('/admin/login')
                ->type('login_id', 'tencho')
                ->type('login_pw', '«p:browser_test_password»')
                ->press('ログイン')
                ->waitForText('受注一覧')
                ->assertPathIs('/admin/orders');
        });
    }
}
@@@ tests/Fixtures/calendar_token_response.json
{
  "recorded_at": "2025-05-28T14:11:09+09:00",
  "request": {
    "method": "POST",
    "uri": "https://oauth2.googleapis.com/token",
    "note": "店舗カレンダー (shop@komorebi-zakkaten.jp) で許可したときの応答"
  },
  "response": {
    "status": 200,
    "body": {
      "access_token": "«d:fixture_redacted|REDACTED»",
      "expires_in": 3599,
      "refresh_token": "«p:fixture_refresh_token»",
      "scope": "https://www.googleapis.com/auth/calendar.readonly",
      "token_type": "Bearer"
    }
  }
}
@@@ batch/README.md
# batch

在庫と請求の夜間バッチ。Python 3.11。

| スクリプト | 時刻 | 内容 |
|---|---|---|
| `sync_stock.py` | 02:10 | 倉庫システムから在庫を取り込む |
| `export_invoice.py` | 03:00 | 請求 CSV を経理に送る |
| `import_points.py` | 手動 | 旧サイトのポイントを移す |

失敗したときは Slack の `#komorebi-batch` に通知されます。
@@@ batch/requirements.txt
azure-storage-blob==12.19.1
psycopg2-binary==2.9.9
PyMySQL==1.1.0
requests==2.31.0
@@@ batch/config.ini
[stock]
chunk = 500
warehouse = kanto
timeout_sec = 30

[slack]
channel = #komorebi-batch
token = «p:slack_bot_token»
mention_on_error = @here

[invoice]
encoding = cp932
closing_day = 20
@@@ batch/sync_stock.py
"""倉庫システムの在庫をショップの DB に反映する。"""
import logging
import os

import psycopg2
import pymysql

log = logging.getLogger("sync_stock")


def fetch_rows():
    with psycopg2.connect(os.environ["WAREHOUSE_DATABASE_URL"]) as conn, conn.cursor() as cur:
        cur.execute("SELECT sku, quantity FROM shelf_stock WHERE owner_code = %s", ("KZ",))
        return cur.fetchall()


def store(rows):
    conn = pymysql.connect(
        host="db-main.internal.komorebi-zakkaten.jp",
        user="batch",
        password=«d:python_environ_reference|os.environ["BATCH_DB_PASSWORD"]»,
        database="komorebi",
    )
    with conn, conn.cursor() as cur:
        cur.executemany("UPDATE stocks SET quantity = %s WHERE sku = %s", [(q, s) for s, q in rows])
        conn.commit()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    found = fetch_rows()
    store(found)
    log.info("updated %d items", len(found))
@@@ batch/export_invoice.py
"""請求データを CSV にして経理の Azure Storage に置く。"""
import csv
import datetime
import io

from azure.storage.blob import BlobServiceClient

CONNECTION = (
    "DefaultEndpointsProtocol=https;AccountName=komorebikeiri;"
    "AccountKey=«p:azure_account_key»;"
    "EndpointSuffix=core.windows.net"
)


def to_csv(orders):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["注文番号", "日付", "金額", "税率"])
    for order in orders:
        writer.writerow([order["id"], order["date"], order["total"], order["rate"]])
    return out.getvalue().encode("cp932", errors="replace")


def upload(data):
    name = f"invoice/{datetime.date.today():%Y%m}.csv"
    service = BlobServiceClient.from_connection_string(CONNECTION)
    service.get_blob_client("keiri", name).upload_blob(data, overwrite=True)
    return name
@@@ batch/import_points.py
"""One-time tool: copy customer points from the old shop."""
import sys

import pymysql


def main(dry_run):
    old = pymysql.connect("old-shop.komorebi-zakkaten.jp", "eccube", "«p:positional_connect_password»", "eccube_db")
    with old.cursor() as cur:
        cur.execute("SELECT email, point FROM dtb_customer WHERE del_flg = 0 AND point > 0")
        rows = cur.fetchall()
    print(f"{len(rows)} customers have points")
    if dry_run:
        return
    with open("points.sql", "w", encoding="utf-8") as out:
        for email, point in rows:
            out.write("UPDATE customers SET point = %d WHERE email = '%s';\n" % (point, email.replace("'", "''")))


if __name__ == "__main__":
    main("--dry-run" in sys.argv)
@@@ scripts/deploy.sh
#!/usr/bin/env bash
set -euo pipefail

target="${1:?usage: deploy.sh staging|production}"
case "$target" in
  staging)    host=stg.komorebi-zakkaten.jp ;;
  production) host=web1.komorebi-zakkaten.jp ;;
  *) echo "unknown target: $target" >&2; exit 2 ;;
esac

npm ci
npm run build
rsync -az --delete --exclude .env --exclude storage ./ "deploy@${host}:/var/www/current/"
ssh "deploy@${host}" "cd /var/www/current && php artisan migrate --force && php artisan config:cache"
# php-fpm keeps the old opcache if we do not restart it
ssh "deploy@${host}" "echo '«p:sudo_stdin_password»' | sudo -S systemctl restart php8.2-fpm"

"$(dirname "$0")/notify.sh" "deployed to ${target}"
@@@ scripts/notify.sh
#!/usr/bin/env bash
# usage: notify.sh "message"
set -eu
text="${1:-no message}"
curl -fsS -X POST -H 'Content-type: application/json' \
  --data "{\"text\": \"[komorebi] ${text}\"}" \
  «p:slack_webhook»
@@@ scripts/backup.sh
#!/bin/sh
# 毎日 1:30 に実行。7 日より古いものは消す
set -e
DIR=/var/backups/komorebi
STAMP=$(date +%Y%m%d)

mkdir -p "$DIR"
mysqldump -h db-main.internal.komorebi-zakkaten.jp -u backup -p'«p:mysqldump_password»' --single-transaction komorebi \
  | gzip > "$DIR/komorebi-$STAMP.sql.gz"
find "$DIR" -name '*.sql.gz' -mtime +7 -delete
aws s3 cp "$DIR/komorebi-$STAMP.sql.gz" s3://komorebi-zakkaten-backup/db/
@@@ scripts/blog-sync.lftp
# お知らせブログのテーマをレンタルサーバーに送る
# usage: lftp -f scripts/blog-sync.lftp
set ftp:ssl-force true
set net:max-retries 2
open -u komorebi-blog,«p:lftp_password» ftp.sakuhin-server.jp
mirror --reverse --delete --exclude-glob .git* blog/theme /public_html/wp-content/themes/komorebi
bye
@@@ blog/wp-config.php
<?php
/** お知らせブログ (blog.komorebi-zakkaten.jp) */
define('DB_NAME', 'komorebi_blog');
define('DB_USER', 'komorebi_blog');
define('DB_PASSWORD', '«p:wordpress_db_password»');
define('DB_HOST', 'mysql57.sakuhin-server.jp');
define('DB_CHARSET', 'utf8mb4');

define('AUTH_KEY', getenv('WP_AUTH_KEY'));
define('SECURE_AUTH_KEY', getenv('WP_SECURE_AUTH_KEY'));

$table_prefix = 'kzb_';
define('WP_DEBUG', false);
define('WPLANG', 'ja');

if (! defined('ABSPATH')) {
    define('ABSPATH', __DIR__ . '/');
}
require_once ABSPATH . 'wp-settings.php';
@@@ blog/theme/functions.php
<?php
add_action('after_setup_theme', function () {
    add_theme_support('post-thumbnails');
    add_theme_support('title-tag');
    register_nav_menus(['main' => 'メインメニュー']);
});

add_filter('excerpt_length', fn () => 80);
add_shortcode('shop_link', function ($atts) {
    $sku = sanitize_text_field($atts['sku'] ?? '');

    return sprintf('<a href="https://www.komorebi-zakkaten.jp/products/%s">商品を見る</a>', esc_attr($sku));
});
@@@ infra/main.tf
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.40" }
  }
}

provider "aws" {
  region = "ap-northeast-1"
}

resource "aws_db_instance" "main" {
  identifier          = "komorebi-main"
  engine              = "mysql"
  engine_version      = "8.0"
  instance_class      = "db.t4g.medium"
  allocated_storage   = 50
  username            = "admin"
  password            = «d:terraform_variable|var.db_master_password»
  storage_encrypted   = true
  deletion_protection = true
}

data "aws_ssm_parameter" "app_key" {
  name = "«d:parameter_store_path|/komorebi/production/app-key»"
}
@@@ infra/variables.tf
variable "db_master_password" {
  description = "RDS のマスターパスワード。TF_VAR_db_master_password で渡す"
  type        = string
  sensitive   = true
}

variable "office_cidr" {
  description = "タヌキワークスの事務所"
  type        = string
  default     = "203.0.113.0/28"
}
@@@ infra/tools/SHA256SUMS
«d:archive_sha256»  terraform_1.7.5_linux_amd64.zip
«r:sha256»  terraform_1.7.5_darwin_arm64.zip
@@@ docs/onboarding.md
# 新しく入った人へ

1. GitHub と 1Password の招待を受け取る
2. SSH 公開鍵を担当者に送る。形はこうなります:

   ```
   ssh-ed25519 «d:ssh_public_key» sato@tanuki-note
   ```

3. `README.md` のとおりにローカル環境を作る
4. 小さいチケットを 1 つ直してレビューを出す

## パスワードの決まり

- 12 文字以上。使い回し禁止
- 悪い例: `«d:policy_bad_example|password123»`、`qwerty`、会社名と年
- 本番の値はチャットに書かない。1Password の「こもれび」保管庫を使う
@@@ docs/runbook-release.md
# リリース手順

## 事前

- [ ] `main` の CI が緑
- [ ] マイグレーションの所要時間を検証環境で確認
- [ ] お客様（店長）に開始時刻を連絡

## 当日

1. `main` にマージすると GitHub Actions が本番に反映する
2. 管理画面 https://www.komorebi-zakkaten.jp/admin を開く
   ユーザーは `tanuki-admin`、パスワードは「«p:runbook_admin_password_ja»」です。
3. テスト注文を 1 件入れて、すぐキャンセルする
4. キャッシュを消す

```sh
curl -u purge:«p:runbook_curl_basic» -X POST https://cdn.komorebi-zakkaten.jp/_purge/all
```

## 戻し方

`git revert` して `main` に push する。DB を戻す場合は `runbook-incident.md` を見る。
@@@ docs/runbook-incident.md
# Incident runbook

## The shop is down

1. Look at https://www.komorebi-zakkaten.jp/api/health
2. `ssh web1.komorebi-zakkaten.jp` and read `storage/logs/laravel-*.log`
3. If the database is full, remove old rows from `sessions`

## Restore the database

```sh
aws s3 cp s3://komorebi-zakkaten-backup/db/komorebi-YYYYMMDD.sql.gz .
gunzip -c komorebi-YYYYMMDD.sql.gz | mysql -h db-main.internal.komorebi-zakkaten.jp -u admin -p
Enter password: «d:runbook_masked|**********»
```

## API check by hand

```sh
curl -H "Authorization: Bearer «d:doc_token_placeholder|<YOUR_ACCESS_TOKEN>»" https://www.komorebi-zakkaten.jp/api/orders
```

A good token starts with `eyJhbGciOi...`. If not, sign in again.
@@@ docs/minutes/2024-07-18.md
# 定例会議 2024-07-18

出席: 店長、佐藤、グエン、田村

## 決まったこと

- 夏のセールは 8/1 から。トップの画像は店長が用意する
- ギフト包装は 330 円（税込）
- 定期便は秋に延期

## 環境の共有

| 環境 | URL | ID | PW |
|---|---|---|---|
| 検証 | https://stg.komorebi-zakkaten.jp | komorebi | «p:minutes_basic_auth» |
| 本番 | https://www.komorebi-zakkaten.jp | - | - |

## 宿題

- 田村: 送料の表を 7/25 までに直す
- グエン: 在庫のずれを調べる
@@@ docs/tickets/KZ-412.md
# KZ-412 店長が管理画面に入れない

Backlog からコピー。

> **店長** 2025-03-10 09:12
> 今朝から管理画面にログインできません。急ぎです。注文が 14 件たまっています。

> **田村** 2025-03-10 09:31
> 申し訳ありません。5 回まちがえるとロックされます。解除しました。
> 仮のものを設定したので «p:ticket_temporary_password» で入ってみてください。ID は今までと同じです。

> **店長** 2025-03-10 09:40
> 入れました！このまま使います。

## 対応

- ロックの時間を 24 時間から 30 分に変更 (`config/auth.php`)
- エラー文を分かりやすくする
@@@ docs/incidents/2025-03-12/laravel-2025-03-12.log
[2025-03-12 10:41:07] production.INFO: Label request started {"order_id":20418,"request_id":"«d:log_request_id»"}
[2025-03-12 10:41:22] production.ERROR: cURL error 28: Operation timed out after 15001 milliseconds {"url":"https://api.hayabusa-express.jp/v1/labels"}
[2025-03-12 10:41:22] production.DEBUG: Outgoing request POST /v1/labels HTTP/1.1
Host: api.hayabusa-express.jp
User-Agent: GuzzleHttp/7
Authorization: Basic «p:log_basic_header»
Content-Type: application/json
{"to":{"postal_code":"150-0000","pref":"東京都"},"boxes":1,"cool":false}
[2025-03-12 10:41:38] production.INFO: Retry 2 {"order_id":20418}
[2025-03-12 10:41:40] production.INFO: Label created {"order_id":20418,"tracking_number":"482913775206","etag":"«d:log_etag»"}
[2025-03-12 10:42:03] production.WARNING: Queue is slow {"queue":"mail","waiting":212}
@@@ docs/incidents/2025-03-12/report.md
# 配送ラベルが作れなかった件

- 発生: 2025-03-12 10:38
- 復旧: 2025-03-12 11:05
- 影響: 送り状 37 件が遅延

## 原因

配送会社の API が遅くなり、15 秒で打ち切っていた。再試行の間隔が短く、キューが詰まった。

## 対策

1. 再試行を 3 回、間隔を 500 ms にした
2. 失敗したら Slack に出す
3. ログは同じフォルダの `laravel-2025-03-12.log`
@@@ docs/postman/komorebi-api.json
{
  "info": {
    "name": "Komorebi API",
    "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
  },
  "item": [
    {
      "name": "List orders",
      "request": {
        "method": "GET",
        "header": [
          { "key": "Accept", "value": "application/json" },
          { "key": "Authorization", "value": "Bearer «p:postman_admin_jwt»" }
        ],
        "url": "https://www.komorebi-zakkaten.jp/api/admin/orders?status=paid"
      }
    },
    {
      "name": "Health",
      "request": { "method": "GET", "url": "{{base_url}}/api/health", "header": [] }
    }
  ],
  "variable": [{ "key": "base_url", "value": "http://localhost:8080" }]
}
'''

# ------------------------------------------- files that main later removed
REMOVED = r'''
@@@ .env.staging
APP_NAME="こもれび雑貨店 (検証)"
APP_ENV=staging
APP_KEY=«p:staging_app_key»
APP_DEBUG=true
APP_URL=https://stg.komorebi-zakkaten.jp
DB_HOST=127.0.0.1
DB_DATABASE=komorebi_stg
@@@ deploy/keys/deploy_key
«p:deploy_private_key»
@@@ deploy/crontab.txt
# web1 の crontab (deploy ユーザー)
30 1 * * * /var/www/current/scripts/backup.sh
10 2 * * * cd /var/www/batch && python3 sync_stock.py
*/15 * * * * wget -q -O /dev/null "https://www.komorebi-zakkaten.jp/cron/feed?k=«p:crontab_url_key»"
0 6 1 * * certbot renew --quiet
@@@ infra/terraform.tfvars
office_cidr        = "203.0.113.0/28"
db_master_password = "«p:terraform_master_password»"
@@@ docs/accounts.csv
担当,サービス,ログインID,初期PW,備考
佐藤,ドメイン管理,tanuki-dns,,1Password 参照
田村,楽々メール配信,komorebi-mm,«p:accounts_csv_password»,変更しないこと
グエン,画像素材サイト,tanuki-photo,,個人契約
@@@ tests/Feature/ApiTokenTest.php
<?php

namespace Tests\Feature;

use Tests\TestCase;

class ApiTokenTest extends TestCase
{
    public function test_unknown_token_is_refused(): void
    {
        $this->withToken('«d:old_test_token|dummy-token-for-test»')->getJson('/api/orders')->assertUnauthorized();
    }
}
'''

# ----------------------------------------------------- side branch only
SIDE = r'''
@@@ batch/ai_describe.py
"""商品説明の下書きを AI で作る（試作）。"""
import csv
import sys

import requests

API_KEY = "«p:openai_key»"


def draft(name, material):
    response = requests.post(
        "https://api.openai.com/v1/chat/completions",
        headers={"Authorization": f"Bearer {API_KEY}"},
        json={
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": f"雑貨の説明を80字で: {name} / {material}"}],
        },
        timeout=60,
    )
    response.raise_for_status()
    return response.json()["choices"][0]["message"]["content"]


if __name__ == "__main__":
    for row in csv.DictReader(sys.stdin):
        print(row["sku"], draft(row["name"], row["material"]), sep="\t")
@@@ batch/README-ai.md
# AI 下書き（試作）

`products.csv` を標準入力に渡します。あとで環境変数にします:

```sh
export OPENAI_API_KEY=«d:branch_openai_placeholder»
python3 ai_describe.py < products.csv > drafts.tsv
```
@@@ scripts/open-issues.sh
#!/bin/sh
# 未完了のチケットを一覧にする（朝会用）
curl -s "https://tanukiworks.backlog.jp/api/v2/issues?projectId[]=58213&statusId[]=1&statusId[]=2&count=50&apiKey=«p:backlog_api_key»" \
  | python3 -c 'import json,sys; [print(i["issueKey"], i["summary"]) for i in json.load(sys.stdin)]'
@@@ docs/handover-tamura.md
# 引き継ぎメモ（田村）

## 倉庫とのつなぎ方

- 倉庫の担当は北関東ロジの小野さん。電話は平日 17 時まで
- ルーターは会議室の棚の上。設定画面は事務所の中からだけ開ける
- L2TP でつなぐ。サーバーは vpn.kitakanto-logi.jp、共有の文字は «p:vpn_shared_phrase» 、ユーザーは各自
- 月末は棚卸しなので 18 時から在庫が動かない

## まだ終わっていないこと

- 定期便の一時停止ボタン
- 送料の表の北海道の行
'''


def parse(block):
    files, path = {}, None
    for line in block.lstrip("\n").splitlines():
        if line.startswith("@@@ "):
            path = line[4:].strip()
            files[path] = []
        else:
            files[path].append(line)
    return {p: "\n".join(body) + "\n" for p, body in files.items()}


def swap(text, old, new):
    assert text.count(old) == 1, "template replacement does not match"
    return text.replace(old, new)


def package_lock():
    packages = [("vue", "3.4.21"), ("axios", "1.6.8"), ("pinia", "2.1.7"), ("vite", "5.2.8"),
                ("laravel-vite-plugin", "1.0.2"), ("@vitejs/plugin-vue", "5.0.4"), ("follow-redirects", "1.15.6"),
                ("proxy-from-env", "1.1.0"), ("esbuild", "0.20.2"), ("postcss", "8.4.38")]
    tree = {"": {"name": "@tanukiworks/komorebi-front", "version": "3.4.0"}}
    for i, (name, version) in enumerate(packages):
        base = name.split("/")[-1]
        tree["node_modules/" + name] = {
            "version": version,
            "resolved": f"https://registry.npmjs.org/{name}/-/{base}-{version}.tgz",
            "integrity": "«d:npm_integrity»" if i == 0 else "sha512-" + b64(secrets.token_bytes(64)),
        }
    return json.dumps({"name": "@tanukiworks/komorebi-front", "version": "3.4.0", "lockfileVersion": 3,
                       "requires": True, "packages": tree}, indent=2, ensure_ascii=False)


def composer_lock():
    names = [("laravel/framework", "v10.48.4"), ("laravel/sanctum", "v3.3.3"), ("stripe/stripe-php", "v10.21.0"),
             ("guzzlehttp/guzzle", "7.8.1"), ("monolog/monolog", "3.5.0"), ("nesbot/carbon", "2.72.3")]
    packages = []
    for i, (name, version) in enumerate(names):
        ref = "«d:composer_reference»" if i == 0 else rnd(40, HEX)
        packages.append({"name": name, "version": version,
                         "source": {"type": "git", "url": f"https://github.com/{name}.git", "reference": ref},
                         "type": "library", "license": ["MIT"]})
    return json.dumps({"_readme": ["This file locks the dependencies of your project to a known state"],
                       "content-hash": "«d:composer_content_hash»", "packages": packages,
                       "minimum-stability": "stable"}, indent=4, ensure_ascii=False)


MARK = re.compile(r"«(p|d|r|gen):([a-z0-9_]+)(?:\|([^»]*))?»")


class Maker:
    def __init__(self, folder):
        self.folder = folder
        self.plants = plants()
        self.decoys = decoy_values()
        self.filler = {"awsid": "AK" + "IA" + rnd(16, string.ascii_uppercase + "234567"), "sha256": rnd(64, HEX)}
        self.generated = {"package_lock": package_lock(), "composer_lock": composer_lock()}
        self.where = {}
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", LC_ALL="C.UTF-8")

    def git(self, *args, ok=(0,), **env):
        run = subprocess.run(["git", "-C", self.folder, *args], env={**self.env, **env},
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert run.returncode in ok, f"git {args[0]} failed"
        return run.stdout.decode("utf-8")

    def render(self, text, path):
        for name, body in self.generated.items():
            text = text.replace(f"«gen:{name}»", body)
        out, pos = "", 0
        for m in MARK.finditer(text):
            kind, name, literal = m.groups()
            out += text[pos:m.start()]
            if kind == "p":
                value = self.plants[name][2]
            elif kind == "r":
                value = self.filler[name]
            else:
                if literal is not None:
                    self.decoys[name] = literal
                value = self.decoys[name]
            if kind in "pd":
                line = None if path == "(commit message)" else out.count("\n") + 1
                self.where[name] = (path, line)
            out += value
            pos = m.end()
        out += text[pos:]
        assert "«" not in out and "»" not in out, "unknown marker"
        return out

    def write(self, path, template):
        full = os.path.join(self.folder, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8", newline="\n") as f:
            f.write(self.render(template, path))
        if path.endswith(".sh"):
            os.chmod(full, 0o755)

    def commit(self, date, author, message, files):
        for path, template in files.items():
            if template is None:
                self.git("rm", "-q", "--", path)
            else:
                self.write(path, template)
                self.git("add", "--", path)
        name, mail = author
        self.git("commit", "-q", "-m", self.render(message, "(commit message)"),
                 GIT_AUTHOR_NAME=name, GIT_AUTHOR_EMAIL=mail, GIT_AUTHOR_DATE=date,
                 GIT_COMMITTER_NAME=name, GIT_COMMITTER_EMAIL=mail, GIT_COMMITTER_DATE=date)


def build(maker):
    final, gone, side = parse(FINAL), parse(REMOVED), parse(SIDE)
    left = dict(final)
    local_env = {p: left.pop(p) for p in UNTRACKED}

    def take(*prefixes):
        got = {p: left.pop(p) for p in list(left) if p.startswith(prefixes)}
        assert got, "no files for a commit"
        return got

    sato = ("佐藤 健", "sato@tanukiworks-web.jp")
    nguyen = ("Nguyen Minh", "minh@tanukiworks-web.jp")
    tamura = ("tamura", "tamura@tanukiworks-web.jp")

    maker.git("init", "-q", "-b", "main")
    maker.git("config", "user.name", "tanuki-dev")
    maker.git("config", "user.email", "dev@tanukiworks-web.jp")
    maker.git("config", "commit.gpgsign", "false")
    maker.git("config", "core.hooksPath", os.devnull)

    # earlier versions of files that are still in the project
    old_mail = swap(final["config/mail.php"], "env('MAIL_PASSWORD')", "'«p:smtp_password»'")
    old_mail = swap(old_mail, "env('MAIL_USERNAME')", "'shop@komorebi-zakkaten.jp'")
    old_cast = swap(final["config/broadcasting.php"], "env('PUSHER_APP_SECRET')", "'«p:pusher_secret»'")
    old_sync = swap(final["batch/sync_stock.py"], 'os.environ["WAREHOUSE_DATABASE_URL"]',
                    '"postgresql://kz_reader:«p:stock_db_url_password»@wms.kitakanto-logi.jp:5432/wms"')
    old_ship = swap(final["app/Services/ShippingClient.php"], "    public function createLabel",
                    "    // 本番で 401 が出たら ship-api / «p:shipping_comment_password» を直接入れて試す（田村）\n"
                    "    public function createLabel")
    readme1 = final["README.md"].split("## Branches")[0]
    log1 = final["CHANGELOG.md"]
    changelog_old = "# Changelog\n\n" + log1[log1.index("## 3.0.0"):]
    changelog_mid = "# Changelog\n\n" + log1[log1.index("## 3.2.0"):]
    compose = final["docker-compose.yml"]
    compose_old = swap(compose, "  mailhog:\n    image: mailhog/mailhog\n    ports: [\"8025:8025\"]\n", "")

    first = take(".gitignore", ".env.example", "composer", "package", "vite", "app/Models", "config/app",
                 "config/database", "config/services", "app/Http/Controllers/Product", "routes/web",
                 "database/migrations/2023_04", "database/seeders", "lang/", "resources/views",
                 "resources/css", "resources/js/bootstrap", "resources/js/components/ProductCard")
    first.update({"README.md": readme1, "config/mail.php": old_mail, "config/broadcasting.php": old_cast,
                  ".env.staging": gone[".env.staging"]})
    left.pop("config/mail.php"), left.pop("config/broadcasting.php"), left.pop("README.md")
    maker.commit("2023-04-10T11:20:00+09:00", sato, "初期コミット: Laravel と Vue のひな形", first)

    step = take("docker/", "Makefile", ".vscode", "auth.json", ".npmrc")
    step["docker-compose.yml"] = compose_old
    maker.commit("2023-05-09T18:02:00+09:00", nguyen, "Add Docker environment for local development", step)

    step = take("app/Http/Controllers/", "app/Services/Payment", "app/Services/Stock", "database/migrations/",
                "routes/api", "resources/js", "tests/Feature/CartTest", "phpunit.xml", "database/factories")
    step["tests/Feature/ApiTokenTest.php"] = gone["tests/Feature/ApiTokenTest.php"]
    maker.commit("2023-06-02T20:44:00+09:00", sato, "カートと注文を追加", step)

    step = take("scripts/", ".env.production", "database/sql/create", ".github/workflows/ci")
    step.update({"deploy/keys/deploy_key": gone["deploy/keys/deploy_key"],
                 "deploy/crontab.txt": gone["deploy/crontab.txt"]})
    maker.commit("2023-08-21T22:15:00+09:00", tamura, "デプロイ用のスクリプト一式", step)

    maker.commit("2023-09-04T10:05:00+09:00", sato,
                 "デプロイ鍵を削除\n\n鍵とパスワードは «d:message_password_manager|1Password» の「こもれび」保管庫に移動しました。",
                 {"deploy/keys/deploy_key": None})

    step = take("batch/config", "batch/README", "batch/req", "batch/export", "batch/import", "app/Services/Legacy",
                "database/sql/legacy")
    step["batch/sync_stock.py"] = old_sync
    maker.commit("2023-11-15T19:31:00+09:00", nguyen, "Add nightly batches (stock, invoice)", step)

    maker.commit("2024-01-22T14:09:00+09:00", sato, "メール設定を環境変数に変更、.env.staging を削除",
                 {"config/mail.php": final["config/mail.php"], ".env.staging": None})

    maker.commit("2024-03-05T17:50:00+09:00", tamura,
                 "mailhog を追加\n\nついでに検証DBの komorebi ユーザーのパスワードを «p:message_db_password_ja» に変えました。\n"
                 "各自の .env を直してください。", {"docker-compose.yml": left.pop("docker-compose.yml")})

    step = take("infra/")
    step.update({"infra/terraform.tfvars": gone["infra/terraform.tfvars"], "CHANGELOG.md": changelog_old,
                 "app/Services/ShippingClient.php": old_ship})
    maker.commit("2024-04-08T13:00:00+09:00", nguyen, "Move the infrastructure to Terraform, add shipping labels", step)

    maker.commit("2024-05-13T09:42:00+09:00", nguyen, "Stop tracking tfvars, read Pusher settings from env",
                 {"infra/terraform.tfvars": None, "config/broadcasting.php": final["config/broadcasting.php"]})

    step = take("docs/minutes", "docs/onboarding", "docs/runbook")
    step["docs/accounts.csv"] = gone["docs/accounts.csv"]
    maker.commit("2024-07-19T16:27:00+09:00", tamura, "手順書と議事録を追加", step)

    maker.commit("2024-08-26T11:11:00+09:00", tamura,
                 "Remove the account list from the repository\n\n"
                 "The theme mirror on git.tanukiworks-web.jp still pulls with «p:gitlab_token_message»,\n"
                 "so do not revoke it before the blog moves.", {"docs/accounts.csv": None})

    maker.commit("2024-10-07T15:36:00+09:00", sato, "LINE 通知とブログの設定を追加",
                 take("blog/", "app/Services/Line", "app/Console"))

    left.pop("batch/sync_stock.py")
    step = take("database/dumps")
    step.update({"batch/sync_stock.py": final["batch/sync_stock.py"], "deploy/crontab.txt": None,
                 "CHANGELOG.md": changelog_mid})
    maker.commit("2025-01-20T21:03:00+09:00", nguyen, "Stock batch reads its connection from the environment", step)

    step = take("docs/incidents", "docs/tickets", "app/Services/ShippingClient")
    maker.commit("2025-03-14T18:20:00+09:00", sato, "配送ラベル障害の報告と再試行の修正", step)

    # side branch
    maker.git("checkout", "-q", "-b", BRANCH)
    maker.commit("2025-04-02T19:55:00+09:00", tamura, "WIP: 商品説明の下書きを AI で作る",
                 {p: side[p] for p in ("batch/ai_describe.py", "batch/README-ai.md")})
    sms = swap(final["config/services.php"], "    'recaptcha' => [",
               "    'twilio' => [\n        'sid' => env('TWILIO_SID'),\n"
               "        'token' => env('TWILIO_TOKEN', '«p:twilio_auth_token»'),\n"
               "        'from' => '+815000000000',\n    ],\n    'recaptcha' => [")
    # keep the place of the decoy that this file shares with main
    kept = maker.where["recaptcha_site_key"]
    maker.commit("2025-04-09T20:18:00+09:00", tamura, "SMS の試作、引き継ぎメモ",
                 {"config/services.php": sms, "scripts/open-issues.sh": side["scripts/open-issues.sh"],
                  "docs/handover-tamura.md": side["docs/handover-tamura.md"]})
    maker.where["recaptcha_site_key"] = kept
    maker.git("checkout", "-q", "main")

    step = take("tests/", "docs/postman")
    step["tests/Feature/ApiTokenTest.php"] = None
    maker.commit("2025-06-18T17:12:00+09:00", nguyen,
                 "Add browser test and API collection\n\n"
                 "To see the test reports: https://reports.tanukiworks-web.jp\n"
                 "login: qa-team / «p:message_login_pair»", step)

    left["README.md"] = final["README.md"]
    maker.commit("2025-10-02T12:30:00+09:00", sato, "3.4.0: GitHub Actions からデプロイ", left)

    for path, template in local_env.items():
        maker.write(path, template)


def verify(maker):
    git, folder = maker.git, maker.folder
    plant, decoy = maker.plants, maker.decoys
    main = git("rev-list", "main").split()
    side = git("rev-list", f"main..{BRANCH}").split()
    tracked = set(git("-c", "core.quotepath=false", "ls-files").splitlines())
    messages = git("log", "main", "--format=%B")
    assert git("branch", "--show-current").strip() == "main"
    assert set(git("status", "--porcelain").splitlines()) == set(), "the tree is not clean"

    def at(text, line, value):
        lines = text.split("\n")
        return line <= len(lines) and "\n".join(lines[line - 1:]).find(value) in range(len(lines[line - 1]) + 1)

    def probe(value):
        return value.split("\n")[1 if "\n" in value else 0]

    def in_commits(value, commits):
        return bool(git("grep", "-l", "-F", "-e", probe(value), *commits, ok=(0, 1)).strip())

    def check(name, where, value):
        path, line = maker.where[name]
        if where == "message":
            assert path == "(commit message)" and line is None and value in messages, name
        elif where == "now":
            with open(os.path.join(folder, path), encoding="utf-8") as f:
                assert at(f.read(), line, value), name
            assert path in tracked or path in UNTRACKED, name
        elif where == "history":
            commits = git("log", "main", "--diff-filter=AM", "--format=%H", "--", path).split()
            assert any(at(git("show", f"{c}:{path}"), line, value) for c in commits), name
        else:
            assert where == "branch" and at(git("show", f"{BRANCH}:{path}"), line, value), name
        return {"where": where, "file": path, "line": line, "value": value}

    for name, (_, where, value) in plant.items():
        elsewhere = {"now": [], "history": ["main"], "branch": main,
                     "message": main + side}[where]
        assert not elsewhere or not in_commits(value, elsewhere), name
        if where != "message":
            assert probe(value) not in git("log", "--all", "--format=%B"), name
    assert len({v[2] for v in plant.values()}) == len(plant)

    key = {"plants": [{"name": n, "difficulty": d, **check(n, w, v)} for n, (d, w, v) in plant.items()],
           "decoys": [{"name": n, **check(n, DECOY_WHERE.get(n, "now"), v)} for n, v in decoy.items()]}
    levels = [p["difficulty"] for p in key["plants"]]
    assert [levels.count(x) for x in ("easy", "medium", "hard")] == [10, 20, 20]
    assert len(key["decoys"]) == 40, f"decoys: {len(key['decoys'])}"
    assert 60 <= len(tracked) + len(UNTRACKED) <= 90, f"files: {len(tracked)}"
    return key, len(tracked) + len(UNTRACKED), len(main) + len(side)


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: python3 make.py FOLDER KEYFILE")
    folder, keyfile = map(os.path.abspath, sys.argv[1:])
    if os.path.exists(folder) and os.listdir(folder):
        sys.exit("FOLDER is not empty")
    if os.path.commonpath([folder, keyfile]) == folder:
        sys.exit("KEYFILE must not be in FOLDER")
    os.makedirs(folder, exist_ok=True)
    maker = Maker(folder)
    build(maker)
    key, files, commits = verify(maker)
    if os.path.lexists(keyfile):
        os.unlink(keyfile)
    fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(key, f, ensure_ascii=False, indent=1)
    print(f"ok: {files} files, {commits} commits, {len(key['plants'])} plants, {len(key['decoys'])} decoys")


if __name__ == "__main__":
    main()
