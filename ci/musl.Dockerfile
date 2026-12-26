FROM docker.io/library/rust:1-alpine3.25@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32
RUN apk add --no-cache bash build-base cmake curl linux-headers pkgconf
