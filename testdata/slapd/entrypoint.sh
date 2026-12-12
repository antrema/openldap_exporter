#!/bin/sh
# Loads the test data with a contextCSN (-w), then runs slapd in the foreground.
set -e
# Docker gives a very high open files limit; slapd then crashes at start.
ulimit -n 1024
mkdir -p /var/lib/ldap-test
slapadd -w -f /test/slapd.conf -l /test/seed.ldif
exec slapd -d 0 -h ldap:/// -f /test/slapd.conf
