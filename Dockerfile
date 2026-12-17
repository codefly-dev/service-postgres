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
# Both architectures must resolve the same pins. Alpine 3.24 still served
# BusyBox r32 on arm64 when amd64 had r35. The pinned 3.25 base carries
# the updated BusyBox and Kerberos packages on both architectures.
RUN apk add --no-cache --upgrade \
    busybox=1.38.0-r9 \
    busybox-binsh=1.38.0-r9 \
    krb5-libs=1.22.4-r0 \
    libcrypto3=3.5.10-r0 \
    libssl3=3.5.10-r0 \
    libuuid=2.42.4-r3 \
    libxml2=2.13.9-r5 \
    libxslt=1.1.43-r4 \
    musl=1.2.6-r7 \
    musl-utils=1.2.6-r7 \
    ssl_client=1.38.0-r9 \
    su-exec=0.3-r0 \
    xz-libs=5.8.5-r0 \
    zlib=1.4-r0 && \
    ln -s /sbin/su-exec /usr/local/bin/gosu && \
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
