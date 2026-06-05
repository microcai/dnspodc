#!/bin/bash
TOKEN="77016,0d0bdc01c6d62dc9cfd49501ec7ef6a5"

set -x

v6_prefix=$(dnspodc --prefix)
DOMAIN="microcai.org"

dnspodc -v --addr "${v6_prefix}feec:daff:fed4:be07" --domain ${DOMAIN} --subdomain uck.home --login_token ${TOKEN}
dnspodc -v --addr "${v6_prefix}202:c9ff:febc:987e" --domain ${DOMAIN} --subdomain pc.home --login_token ${TOKEN}
dnspodc -v --addr "${v6_prefix}202:c9ff:fee9:8950" --domain ${DOMAIN} --subdomain nas.home --login_token ${TOKEN}