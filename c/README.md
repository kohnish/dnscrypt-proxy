# C DoH resolver

`c/resolver.c` is a minimal DNS-over-HTTPS forwarder. It listens for UDP and TCP DNS queries and forwards them to configured DoH endpoints with libcurl. Each query is sent to all configured servers at once; the first valid response wins and the rest are cancelled, and SERVFAIL is returned when every upstream fails. It does not perform ordinary port-53 DNS lookups for upstream hostnames: every upstream entry must contain a cached IP address.

## Build

Requires a C compiler, make, and libcurl with HTTP/2 support.

    make -C c doh-resolver

Run manually:

    ./c/doh-resolver [port] [bind-address]

Defaults are port 53 and 0.0.0.0. The optional arguments override the INI listen setting. If the INI is missing or has no servers, the compiled-in defaults are used.

## Configuration

Default file: /etc/doh-resolver/doh-resolver.ini

    [servers]
    listen = 0.0.0.0:53
    servers = 185.43.135.1|odvr.nic.cz, 193.17.47.1|odvr.nic.cz, 91.239.100.100|anycast.uncensoreddns.org

Each entry is `ip|name` or `ip|name|path`. `name` is used for TLS SNI and the HTTP Host header; `ip` is used for the connection. Entries without an IP are ignored. Positive answers are cached for the process lifetime; NODATA and NXDOMAIN answers are cached for 60 seconds.

## Generate the configuration

`c/update-servers.py` fetches the public resolver list online (the DNSCrypt
project's public-resolvers.md), extracts DoH endpoints from the sdns://
stamps, and tests them with curl (HTTP/2, pinned to the stamped IP with TLS
SNI set to the real hostname).

List the DoH servers available online:

    python3 c/update-servers.py --list

Pass server names to print the `servers = ...` config array on stdout:

    python3 c/update-servers.py cloudflare google

Use `--url` to override the list URL and `--no-test` to skip the curl
testing. Python 3 and curl are required. Diagnostics go to stderr. Entries
that fail the test or have no stamped IPv4 address are omitted.

To compare the answers the DoH servers return for a domain:

    python3 c/update-servers.py --check example.com cloudflare google

It looks the domain up (A and AAAA) through every endpoint of the named
servers — all listed servers if no names are given — prints each server's
result next to the system DNS reference, and reports mismatches. Each
server's result is the union of its working endpoints, since anycast
endpoints may legitimately return different IPs. Exits non-zero if a server
has no working endpoint; pass `--strict` to also exit non-zero on any
mismatch.

To rank servers by query latency for a domain:

    python3 c/update-servers.py --latency example.com

It queries A and AAAA through every endpoint of each server (all listed
servers if no names are given, 16 queries in parallel) and prints the
average round-trip time per server, fastest first, along with the A/AAAA
addresses that server returned for the domain — these differ between
servers when a CDN geo-routes by resolver location. Servers that return no
A/AAAA answer for the domain are marked as filtered, and servers whose
answers are only loopback/unspecified addresses (127.0.0.1, 0.0.0.0, ::1,
::) are marked `sinkholed (bad server)`.

To get the config array of the fastest servers for a domain:

    python3 c/update-servers.py --fastest 10 example.com

This measures latency the same way and prints the `servers = ...` array of
the N lowest-latency servers that return a real answer for the domain on
stdout; the ranking, including each server's result addresses, goes to
stderr. Servers that only return NXDOMAIN, empty, or sinkholed answers for
the domain are ineligible.

## OpenRC

The repo contains `c/doh-resolver.init`. Install it as `/etc/init.d/doh-resolver`, then:

    rc-update add doh-resolver default
    rc-service doh-resolver start

The service uses `/usr/bin/doh-resolver`, `/etc/doh-resolver/doh-resolver.ini`, and `/var/log/doh-resolver.log`.

## Local ebuild

The local overlay package is `net-dns/doh-resolver`, tracked from this fork's `c-rewrite` branch:

    /var/db/repos/local/net-dns/doh-resolver/doh-resolver-9999.ebuild

It builds the C binary and installs the binary, default INI, OpenRC init script, generator, and this documentation.

## Tests

With a resolver running on a test port:

    python3 c/tests/run_tests.py 18054

The tests cover UDP A, UDP AAAA, TCP A, and back-to-back A+AAAA bursts.
