# syntax=docker/dockerfile:1
#
# The ebicskit differential oracle: ebics-client-php (MIT) at a pinned commit, plus one test-only
# patch (ebics-client-php.patch: fixed nonce, fixed transaction key, seedable randomness) and the
# JSON CLI in ../php/oracle.php. Built by test/oracle/oracle.ts; see test/oracle/README.md.
#
# Nothing here talks to a bank. Network is needed only at build time (Debian packages, Composer,
# GitHub archive of the pinned commit); the container runs with --network none.

# Base image by digest: the vectors record it (VectorGenerator.image), so it changes only on purpose.
FROM php:8.5-cli@sha256:e33c9c494e41d56e18c4e9609b98dbdeac68682916cd7d2917582492a6e15618 AS oracle

# Extensions ebics-client-php 3.2.1 declares in composer.json that the base image lacks; git
# because the package is installed from source (the dist archive omits doc/schema, the XSDs the
# oracle validates every request against).
RUN apt-get update \
 && apt-get install -y --no-install-recommends libzip-dev unzip git \
 && docker-php-ext-install -j"$(nproc)" bcmath zip \
 && rm -rf /var/lib/apt/lists/*

COPY --from=composer:2@sha256:faffbcaa22e8687143d4d26d474105f78a9ab13cd2835e3292b52d2768d75e50 /usr/bin/composer /usr/bin/composer

# The reference implementation, pinned to the full commit hash (branch 3.x, release 3.2.1).
ARG EBICS_CLIENT_PHP_COMMIT=6f6d430c4adb2d93fd485abe36f20767bc8444bd
WORKDIR /oracle
RUN set -eux; \
    printf '{\n  "name": "ebicskit/oracle",\n  "description": "ebicskit test oracle",\n  "license": "MIT",\n  "require": { "ebics-api/ebics-client-php": "3.x-dev#%s" },\n  "minimum-stability": "dev",\n  "config": { "preferred-install": "source", "allow-plugins": false }\n}\n' "$EBICS_CLIENT_PHP_COMMIT" > composer.json; \
    COMPOSER_ALLOW_SUPERUSER=1 composer install --no-dev --no-interaction --no-progress --classmap-authoritative; \
    composer show --locked --format=json ebics-api/ebics-client-php > /tmp/show.json; \
    grep -q "\"$EBICS_CLIENT_PHP_COMMIT\"" /tmp/show.json || { echo "installed commit is not $EBICS_CLIENT_PHP_COMMIT"; cat /tmp/show.json; exit 1; }; \
    rm -rf /root/.composer /tmp/show.json

# The one patch (test-only hooks; inert unless oracle.php sets them).
COPY ebics-client-php.patch /oracle/ebics-client-php.patch
RUN cd vendor/ebics-api/ebics-client-php && patch -p1 --forward < /oracle/ebics-client-php.patch \
 && cd /oracle && COMPOSER_ALLOW_SUPERUSER=1 composer dump-autoload --no-dev --classmap-authoritative --no-interaction

# Self-signed test certificates are made with this config (deterministic: fixed subject, serial,
# validity and extensions; PKCS#1 v1.5 signatures are deterministic).
COPY cert.cnf /oracle/cert.cnf
COPY oracle.php /oracle/oracle.php

# Committed test keys are mounted here read-only by test/oracle/oracle.ts.
VOLUME ["/vectors/keys"]
USER www-data
ENTRYPOINT ["php", "-d", "display_errors=stderr", "-d", "error_reporting=-1", "/oracle/oracle.php"]
