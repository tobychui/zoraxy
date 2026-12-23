# Examples for the JSON access log

These examples read `access.log`, the JSON access log, which you turn on in Utilities > Logger. Every line is one request, and every value has a name. The examples show how other tools can use the log, and you can adapt them to your setup.

Zoraxy only writes the log. Fail2ban or CrowdSec decides whom to block, so you can change those rules without changing Zoraxy.

Change `/opt/zoraxy/log/access.log` to the log folder of your Zoraxy. If Zoraxy runs behind another proxy or a CDN, check first that `client_ip` shows your visitors and not that proxy, or you block the proxy.

## Fail2ban

Bans addresses that get 401 or 403 too often.

1. Copy `fail2ban/filter.d/zoraxy.conf` to `/etc/fail2ban/filter.d/` and `fail2ban/jail.d/zoraxy.conf` to `/etc/fail2ban/jail.d/`.
2. Try the filter on your log: `fail2ban-regex /opt/zoraxy/log/access.log zoraxy`
3. Load it: `fail2ban-client reload`

## CrowdSec

Reads the requests into the fields that CrowdSec's own HTTP scenarios use.

1. Install the scenarios: `cscli collections install crowdsecurity/base-http-scenarios`
2. Copy `crowdsec/parsers/s01-parse/zoraxy-json-logs.yaml` to `/etc/crowdsec/parsers/s01-parse/` and `crowdsec/acquis.d/zoraxy.yaml` to `/etc/crowdsec/acquis.d/`.
3. Restart CrowdSec, then check the parser: `cscli metrics show parsers`

CrowdSec finds the attackers. To block them you also need one of its bouncers, for example for your firewall.

The parser for the text log on the CrowdSec Hub can stay installed. Read only one of the two logs, or every request counts twice.

## Statistics

`statistics/per-site.sh /opt/zoraxy/log/access.log` prints a line for each site: host, requests, errors, visitors and bytes sent. It needs `jq`.
