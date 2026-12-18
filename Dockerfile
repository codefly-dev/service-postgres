# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

ARG POSTGRES_IMAGE=postgres:17.12-alpine3.25@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325
ARG SOURCE_DATE_EPOCH=0

FROM ${POSTGRES_IMAGE} AS pgvector-builder

ARG PGVECTOR_VERSION=0.8.5
ARG PGVECTOR_SHA256=6f88a5cbdde31666f4b6c1a6b75c51dcbeffe58f9a7d2b26e502d5a6e5e14d44

RUN apk add --no-cache \
    build-base=0.5-r4 \
    clang22=22.1.8-r1 \
    llvm22-dev=22.1.8-r1
ADD --checksum=sha256:${PGVECTOR_SHA256} \
    https://github.com/pgvector/pgvector/archive/refs/tags/v${PGVECTOR_VERSION}.tar.gz \
    /tmp/pgvector.tar.gz
RUN mkdir /tmp/pgvector /tmp/pgvector-install && \
    tar -xzf /tmp/pgvector.tar.gz -C /tmp/pgvector --strip-components=1 && \
    make -C /tmp/pgvector OPTFLAGS="" && \
    make -C /tmp/pgvector DESTDIR=/tmp/pgvector-install install

FROM ${POSTGRES_IMAGE} AS runtime

RUN rm /usr/local/bin/gosu
# --upgrade also upgrades each named package's dependencies, so every package
# this transaction changes is named at its exact version. An unnamed one floats
# with the Alpine index: musl did on 2026-10-26 and moved the image digest.
# Install the entrypoint utilities before replacing /bin/sh: the shell
# registration hook needs add-shell from the base during installation.
RUN apk add --no-cache --upgrade \
    acl-libs=2.3.2-r1 \
    coreutils-env=9.11-r3 \
    coreutils-fmt=9.11-r3 \
    coreutils-sha512sum=9.11-r3 \
    coreutils=9.11-r3 \
    findutils=4.11.0-r2 \
    gawk=5.3.2-r2 \
    grep=3.12-r0 \
    gzip=1.15-r0 \
    less=710-r0 \
    libattr=2.5.2-r2 \
    libblkid=2.42.4-r3 \
    libeconf=0.8.8-r0 \
    libfdisk=2.42.4-r3 \
    libgcc=15.2.0-r9 \
    libmount=2.42.4-r3 \
    libncursesw=6.6_p20261114-r0 \
    libsmartcols=2.42.4-r3 \
    libstdc++=15.2.0-r9 \
    ncurses-terminfo-base=6.6_p20261114-r0 \
    oils-for-unix=0.37.0-r0 \
    pcre2=10.49-r0 \
    readline=8.3.3-r1 \
    sed=4.10-r0 \
    setarch=2.42.4-r3 \
    skalibs-libs=2.16.0.0-r0 \
    util-linux-misc=2.42.4-r3 \
    utmps-libs=0.1.3.4-r1 \
    xz=5.8.5-r0 \
    krb5-libs=1.22.4-r0 \
    libcrypto3=3.5.10-r0 \
    libssl3=3.5.10-r0 \
    libuuid=2.42.4-r3 \
    libxml2=2.13.9-r5 \
    libxslt=1.1.43-r4 \
    musl=1.2.6-r7 \
    musl-utils=1.2.6-r7 \
    su-exec=0.3-r0 \
    xz-libs=5.8.5-r0 \
    zlib=1.4-r0 && \
    ln -s /sbin/su-exec /usr/local/bin/gosu && \
    apk add --no-cache oils-for-unix-binsh=0.37.0-r0 '!busybox' '!busybox-binsh' '!ssl_client' && \
    test ! -e /bin/busybox && \
    rm /var/log/apk.log
COPY --from=pgvector-builder /tmp/pgvector-install/ /

LABEL org.opencontainers.image.source="https://github.com/codefly-dev/service-postgres"

ENV LANG=en_US.utf8
ENV PG_MAJOR=17
ENV PG_VERSION=17.12
ENV PGDATA=/var/lib/postgresql/data

VOLUME ["/var/lib/postgresql/data"]
ENTRYPOINT ["docker-entrypoint.sh"]
STOPSIGNAL SIGINT
EXPOSE 5432
CMD ["postgres"]
