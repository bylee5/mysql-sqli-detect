# Build environment for the sqli_detect plugin.
# Amazon Linux 2023 + MySQL source tree (MYSQL_VERSION), configured once so that only the
# plugin targets have to be compiled afterwards.
FROM amazonlinux:2023

ARG MYSQL_VERSION=8.4.13

RUN dnf -y install \
        gcc gcc-c++ make cmake bison \
        ncurses-devel openssl-devel libtirpc-devel rpcgen \
        tar gzip xz which perl git procps-ng \
    && dnf clean all

WORKDIR /src
RUN curl -sSfL -o mysql.tar.gz \
        https://github.com/mysql/mysql-server/archive/refs/tags/mysql-${MYSQL_VERSION}.tar.gz \
    && tar xzf mysql.tar.gz \
    && mv mysql-server-mysql-${MYSQL_VERSION} mysql-server \
    && rm mysql.tar.gz

# The plugin directories are bind-mounted at build time (scripts/build.sh) and
# picked up by re-running cmake there. Configure now with a placeholder so that
# the expensive part is cached in the image.
RUN mkdir -p /src/mysql-server/plugin/sqli_detect \
    && echo 'MYSQL_ADD_PLUGIN(sqli_detect placeholder.cc MODULE_ONLY)' \
         > /src/mysql-server/plugin/sqli_detect/CMakeLists.txt \
    && echo '' > /src/mysql-server/plugin/sqli_detect/placeholder.cc

WORKDIR /build
RUN cmake /src/mysql-server \
        -DCMAKE_BUILD_TYPE=RelWithDebInfo \
        -DWITH_SSL=system \
        -DWITH_UNIT_TESTS=OFF \
        -DWITH_ROUTER=OFF \
        -DWITH_NDB=OFF \
        -DWITH_NDBCLUSTER=OFF \
        -DWITH_EXAMPLE_STORAGE_ENGINE=OFF \
        -DWITH_CURL=none \
        -DWITH_AUTHENTICATION_WEBAUTHN=OFF \
    > /build/cmake.log 2>&1 \
    || (tail -50 /build/cmake.log; exit 1)

# Pre-build the generated headers that plugins depend on.
RUN make -j"$(nproc)" GenError > /build/generr.log 2>&1 \
    || (tail -50 /build/generr.log; exit 1)
