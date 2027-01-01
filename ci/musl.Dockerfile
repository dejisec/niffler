FROM docker.io/library/rust:1-alpine3.25@sha256:8d4d01b8a90fa378730b35ca7a07c6dae02c95a3b4ca5e4905807206f26ae997
RUN apk add --no-cache bash build-base cmake curl linux-headers pkgconf
