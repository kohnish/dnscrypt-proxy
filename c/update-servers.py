#!/usr/bin/env python3
"""Generate doh-resolver.ini from dnscrypt-proxy server_names.

For each configured server name, find its DoH endpoint(s) and server IP(s)
in the public-resolvers cache, test each endpoint with curl (HTTP/2,
pinned to the cached IP with TLS SNI set to the real hostname), and write
only working entries to the ini as 'ip|name' (or 'ip|name|path').
Endpoints without an IP or that fail the test are omitted from the ini.
"""
import argparse
import base64
import re
import struct
import subprocess
import sys
import urllib.parse

DEFAULT_TOML = '/etc/dnscrypt-proxy/dnscrypt-proxy.toml'
DEFAULT_CACHE = '/var/cache/dnscrypt-proxy/public-resolvers.md'
DEFAULT_OUTPUT = '/etc/doh-resolver/doh-resolver.ini'


def host_char(c):
    return chr(c).isalnum() or c in (46, 45)  # '.' '-'


def doh_urls_from_stamp(d):
    """DoH URLs in a decoded stamp, any path (empty path means /dns-query)."""
    urls = []
    n = len(d)
    for pos in range(8, n):
        L = d[pos]
        if L == 0 or pos + 1 + L >= n:
            continue
        host = d[pos + 1:pos + 1 + L]
        if not all(host_char(c) for c in host):
            continue
        q = pos + 1 + L
        P = d[q]
        if P == 0:
            path = '/dns-query'
            endpos = q + 1
        else:
            if q + 1 + P > n:
                continue
            pb = d[q + 1:q + 1 + P]
            if not pb.startswith(b'/') or not all(32 <= c < 127 for c in pb):
                continue
            path = pb.decode()
            endpos = q + 1 + P
        if endpos != n:
            continue
        url = 'https://' + host.decode() + path
        if url not in urls:
            urls.append(url)
    return urls


def first_ipv4(d):
    m = re.search(rb'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', d)
    return m.group(0).decode() if m else None


def make_query():
    qname = b'\x07example\x03com\x00'
    return (struct.pack('>HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0) + qname
            + struct.pack('>HH', 1, 1))


def doh_test(url, ip, query, timeout=5):
    """POST a DNS query via curl (HTTP/2), optionally pinned to ip."""
    u = urllib.parse.urlsplit(url)
    host = u.hostname
    cmd = ['curl', '-s', '--max-time', str(timeout), '-o', '/dev/null',
           '-w', '%{http_code}', '-X', 'POST',
           '-H', 'Content-Type: application/dns-message',
           '-H', 'Accept: application/dns-message',
           '--data-binary', '@-']
    if ip:
        cmd += ['--resolve', '%s:%d:%s' % (host, u.port or 443, ip)]
    cmd.append(url)
    try:
        res = subprocess.run(cmd, input=query, capture_output=True,
                             timeout=timeout + 2)
        return res.stdout.strip() == b'200'
    except Exception:
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--toml', default=DEFAULT_TOML)
    ap.add_argument('--cache', default=DEFAULT_CACHE)
    ap.add_argument('--output', default=DEFAULT_OUTPUT)
    ap.add_argument('--listen', default='0.0.0.0:53')
    args = ap.parse_args()

    toml = open(args.toml).read()
    m = re.search(r"\nserver_names\s*=\s*\[([^\]]*)\]", toml)
    if not m:
        print('no server_names found in', args.toml)
        return 1
    names = re.findall(r"'([^']+)'", m.group(1))
    print('upstream names: %s' % ', '.join(names))
    md = open(args.cache).read()

    query = make_query()
    entries = []
    for name in names:
        header = '\n## %s\n' % name
        i = md.find(header)
        if i < 0:
            print('%-28s skipped (not in cache)' % name)
            continue
        start = i + len(header)
        end = md.find('\n## ', start)
        block = md[start:end if end >= 0 else len(md)]
        candidates = []
        for s in re.findall(r'sdns://(\S+)', block):
            try:
                d = base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
            except Exception:
                continue
            for url in doh_urls_from_stamp(d):
                ip = first_ipv4(d)
                if not ip:
                    continue  # no cached IP: would need a normal DNS lookup
                if (url, ip) not in candidates:
                    candidates.append((url, ip))
        ok = []
        for url, ip in candidates:
            if doh_test(url, ip, query):
                ok.append((url, ip))
            else:
                print('%-28s FAIL %s (ip %s)' % (name, url, ip))
        for url, ip in ok:
            u = urllib.parse.urlsplit(url)
            host = u.hostname
            path = u.path or '/dns-query'
            if path == '/dns-query':
                entries.append('%s|%s' % (ip, host))
            else:
                entries.append('%s|%s|%s' % (ip, host, path))
        print('%-28s %d/%d DoH endpoint(s) working'
              % (name, len(ok), len(candidates)))

    seen = set()
    uniq = []
    for e in entries:
        if e not in seen:
            seen.add(e)
            uniq.append(e)
    print('ip|name array:', uniq)
    with open(args.output, 'w') as f:
        f.write('# generated by update-servers.py\n')
        f.write('[servers]\n')
        f.write('listen = %s\n' % args.listen)
        f.write('servers = %s\n' % ', '.join(uniq))
    print('wrote %s with %d working server(s)' % (args.output, len(uniq)))
    return 0 if uniq else 1


if __name__ == '__main__':
    sys.exit(main())
