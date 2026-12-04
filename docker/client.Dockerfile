# Test client for the multi-statement / binary protocol checks
# (tests/client/sd_client.c). Linked against the official MySQL client
# library; the client protocol is the same for 8.4 / 9.7 / 26.10 servers.
FROM oraclelinux:9-slim
RUN rpm -i https://repo.mysql.com/mysql84-community-release-el9.rpm \
 && microdnf -y install gcc mysql-community-devel \
 && microdnf clean all
COPY sd_client.c /src/sd_client.c
RUN gcc -O2 -Wall -o /usr/local/bin/sd_client /src/sd_client.c \
        $(mysql_config --cflags --libs)
ENTRYPOINT ["sd_client"]
