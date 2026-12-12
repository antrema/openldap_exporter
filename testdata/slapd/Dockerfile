# Test server for the integration tests: slapd with cn=Monitor, syncprov
# and a database that needs TLS (security tls=1), like the real servers.
FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends slapd ldap-utils \
 && rm -rf /var/lib/apt/lists/*
COPY slapd.conf seed.ldif entrypoint.sh /test/
RUN chmod 0755 /test/entrypoint.sh
EXPOSE 389
ENTRYPOINT ["/test/entrypoint.sh"]
