package dynroute

// DefaultScript is the built-in Lua script used by the default rule.
//
// It is a direct port of the classic nginx "encoded host" gateway map:
//
//	set $server "192.168.100.1";  set $port "2053";
//	set $forward_scheme http;     set $auth_enabled 1;
//
//	{octet}-{port}[-flags]   -> server 192.168.100.{octet}, that port
//	{port}[-flags]           -> default server, that port
//	{ip}-{port}[-flags]      -> explicit IPv4 (4 octets), that port
//
// Everything is parsed here in plain Lua with the standard string library;
// Go parses nothing about the host.
//
// Flags are a trailing lowercase group after the port (nginx: -[a-z]*s):
//
//	s  https upstream            (set $forward_scheme https)
//	i  skip TinyAuth             (set $auth_enabled 0)
//	h  Host/Origin from upstream (set $proxy_host "$server:$port")
//	l  Host/Origin from loopback (set $proxy_host "127.0.0.1:$port")
//
// Available to the script: `host` (string), `zoraxy.*`, and the Lua base,
// string, table and math standard libraries. os/io/debug/package/loadstring are
// not opened.
const DefaultScript = `
-- Split the leftmost DNS label on "-".
local label = host:match("^[^%.]+")

local parts = {}
for field in label:gmatch("[^-]+") do
    parts[#parts + 1] = field
end
local n = #parts
if n == 0 then
    return nil
end

-- Walk right to left: optional flags, then the port, then the address.
local flags = ""
if n >= 2 and parts[n]:match("^%l+$") and parts[n-1]:match("^%d+$") then
    flags = parts[n]
    n = n - 1
end

local port = ""
if n >= 1 and parts[n]:match("^%d+$") then
    port = parts[n]
    n = n - 1
end

-- Remaining parts: 1 = last IPv4 octet, 4 = full IPv4.
local host_octet = "192.168.100.1"
if n == 4 then
    local valid = true
    for i = 1, 4 do
        local o = tonumber(parts[i])
        if not o or o > 255 then valid = false break end
    end
    if valid then
        host_octet = table.concat(parts, ".", 1, 4)
    end
elseif n == 1 then
    local o = tonumber(parts[1])
    if o and o <= 255 then
        host_octet = "192.168.100." .. parts[1]
    end
end

-- Defaults (nginx: set $port "2053"; no encoded port still forwards here).
if port == "" then
    port = "2053"
end

local scheme = flags:find("s", 1, true) and "https" or "http"
local upstream = host_octet .. ":" .. port

local route = {
    upstream    = upstream,
    scheme      = scheme,
    auth        = not flags:find("i", 1, true),  -- -i skips TinyAuth
    websocket   = true,                          -- nginx: $connection_upgrade
    stripPrefix = "/_proxy",                     -- rewrite ^/_proxy(?:/|$)(.*)$ /$1
}

-- Host / Origin handling (nginx defaults to the client Host and Origin):
--   neither flag -> keep client Host/Origin
--   -h           -> Host/Origin = upstream address
--   -l           -> Host/Origin = loopback address
local host_up = flags:find("h", 1, true)
local host_lo = flags:find("l", 1, true)
if host_up or host_lo then
    local proxy_host = host_lo and ("127.0.0.1:" .. port) or upstream
    route.proxyHost = proxy_host
    route.headers = { Origin = scheme .. "://" .. proxy_host }
else
    route.preserveHost = true
end

-- https upstreams use the client Host as SNI and skip certificate verification
-- (nginx: proxy_ssl_name $host; proxy_ssl_verify off).
if scheme == "https" then
    route.tlsServerName = host
    route.tlsSkipVerify = true
end

return route
`
