FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS build
ARG MICROSOCKS_VERSION=1.0.5
ARG MICROSOCKS_SHA256=939d1851a18a4c03f3cc5c92ff7a50eaf045da7814764b4cb9e26921db15abc8
RUN apk add --no-cache build-base curl
RUN curl -fsSL --retry 3 -o /tmp/microsocks.tgz \
      "https://github.com/rofl0r/microsocks/archive/refs/tags/v${MICROSOCKS_VERSION}.tar.gz" \
 && echo "${MICROSOCKS_SHA256}  /tmp/microsocks.tgz" | sha256sum -c - \
 && mkdir /tmp/microsocks && tar -C /tmp/microsocks --strip-components=1 -xzf /tmp/microsocks.tgz \
 && make -C /tmp/microsocks \
 && install -m 0755 /tmp/microsocks/microsocks /usr/local/bin/microsocks

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
COPY --from=build /usr/local/bin/microsocks /usr/local/bin/microsocks
ENTRYPOINT ["/usr/local/bin/microsocks", "-i", "0.0.0.0", "-p", "1080"]
