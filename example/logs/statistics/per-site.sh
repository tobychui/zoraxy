#!/bin/sh
# Requests, errors, visitors and bytes sent for each site, from the Zoraxy JSON access log. Needs jq.
# Usage: ./per-site.sh /opt/zoraxy/log/access.log
jq -rs 'group_by(.host)[] | [.[0].host, length, (map(select(.status >= "400")) | length), (map(.client_ip) | unique | length), (map(.bytes | tonumber) | add)] | @tsv' "$1"
