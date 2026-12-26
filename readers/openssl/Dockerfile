# OpenSSL from Debian 13, used through its C library and its own command-line tool.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS base
ARG OPENSSL=3.5.10-1~deb13u1 SNAPSHOT=20261220T000000Z
# Debian's mirrors keep only the newest version. If this one has gone, take it from the archive of that day.
RUN printf '#!/bin/sh\nset -e\napt-get update -qq\nif ! apt-get install -y -qq --no-install-recommends "$@"; then\n  rm -f /etc/apt/sources.list.d/*\n  for s in "debian trixie" "debian-security trixie-security"; do echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/${s%% *}/%s ${s#* } main"; done > /etc/apt/sources.list\n  apt-get update -qq && apt-get install -y -qq --no-install-recommends --allow-downgrades "$@"\nfi\nrm -rf /var/lib/apt/lists/*\n' "$SNAPSHOT" > /usr/local/bin/get && chmod +x /usr/local/bin/get \
 && get openssl=$OPENSSL libssl3t64=$OPENSSL openssl-provider-legacy=$OPENSSL

FROM base AS build
ARG OPENSSL=3.5.10-1~deb13u1
RUN get gcc libc6-dev libssl-dev=$OPENSSL
COPY reader.c /src/
RUN gcc -O2 -Wall -Wextra -o /reader /src/reader.c -lcrypto

FROM base
COPY --from=build /reader /usr/local/bin/reader
COPY *.cnf /etc/reader/
USER nobody
EXPOSE 7000
CMD ["reader"]
