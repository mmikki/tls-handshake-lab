# The lab's client, server and attacker in between, on Mbed TLS built for the lab (TLS-1): the
# upstream release's archive, pinned by its SHA-256.
# UNSAFE FOR ANY OTHER USE: the programs print keys and secrets on purpose
# (SEC-2).
# Each stage that uses LAB_EVENTS names it again: Podman 4 doesn't pass a
# stage's arguments on to the stages built from it, as Podman 5 does.
ARG LAB_EVENTS=-DMBEDTLS_LAB_EVENTS
FROM docker.io/library/debian:trixie-slim AS mbedtls
RUN apt-get update && apt-get install -y --no-install-recommends \
        bzip2 ca-certificates cmake curl gcc libc6-dev ninja-build patch python3 \
    && rm -rf /var/lib/apt/lists/*
ARG MBEDTLS=4.1.2
ARG MBEDTLS_SHA256=392215e5e4846df04e2f4c4516079303bd73edde837d8f3e68fb4d4d7ddf0126
RUN curl -fsSLo /tmp/m.tar.bz2 "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-$MBEDTLS/mbedtls-$MBEDTLS.tar.bz2" \
    && echo "$MBEDTLS_SHA256  /tmp/m.tar.bz2" | sha256sum -c - \
    && mkdir /mbedtls && tar -xjf /tmp/m.tar.bz2 -C /mbedtls --strip-components=1 && rm /tmp/m.tar.bz2
# The lab's patches, exactly as they were made: --fuzz=0 refuses a patch that
# only nearly fits. Built with LAB_EVENTS empty, they compile to nothing
# (TLS-10): scripts/check.sh upstream compares that with LAB_PATCHES=no.
ARG LAB_EVENTS
ARG LAB_PATCHES=yes
COPY patches /patches
RUN [ "$LAB_PATCHES" = no ] || for p in /patches/*.patch; do patch -d /mbedtls -p1 --fuzz=0 < "$p" || exit 1; done
# Early data is off in Mbed TLS's own configuration. The programs must be
# compiled with the same one, as the library's structures depend on it.
RUN cmake -S /mbedtls -B /build -G Ninja -DCMAKE_BUILD_TYPE=Release "-DCMAKE_C_FLAGS=-DMBEDTLS_SSL_EARLY_DATA $LAB_EVENTS" -DCMAKE_INSTALL_PREFIX=/opt/mbedtls \
        -DENABLE_TESTING=Off -DENABLE_PROGRAMS=Off \
    && cmake --build /build && cmake --install /build

FROM mbedtls AS programs
ARG LAB_EVENTS
COPY src /src
RUN mkdir /out && for p in client server between; do \
        gcc -std=c99 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -O1 -DMBEDTLS_SSL_EARLY_DATA $LAB_EVENTS -I/opt/mbedtls/include \
            -o "/out/lab-$p" "/src/$p.c" /src/lab.c -L/opt/mbedtls/lib -lmbedtls -lmbedx509 -ltfpsacrypto || exit 1; \
    done

FROM docker.io/library/debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3-cryptography && rm -rf /var/lib/apt/lists/*
COPY --from=programs /out/ /usr/local/bin/
# What makes each run's certificates (RUN-6), who sends a copy of the client's early data, who
# tries to read a recorded connection with a leaked key, and who changes what the two say on its way.
COPY lab/certificates.py lab/make_certificates.py lab/attacker.py lab/eavesdropper.py lab/forger.py lab/changer.py /lab/
USER nobody
