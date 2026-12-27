# C DoH resolver

`c/resolver.c` is a minimal DNS-over-HTTPS forwarder. It listens for UDP and TCP DNS queries and forwards them to configured DoH endpoints with libcurl. It does not perform ordinary port-53 DNS lookups for upstream hostnames: every upstream entry must contain a cached IP address.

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

`c/update-servers.py` reads `server_names` from dnscrypt-proxy's TOML and the public-resolvers cache, tests DoH endpoints with curl, prints the upstream names and resulting `ip|name` array, and writes the INI:

    python3 c/update-servers.py --output /etc/doh-resolver/doh-resolver.ini

Use `--toml`, `--cache`, and `--listen` to override defaults. Python 3 and curl are required. Run with sufficient permissions to write the output file. Entries that cannot be tested or have no cached IP are omitted.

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
