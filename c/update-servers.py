#!/usr/bin/env python3
"""List public DoH servers and generate doh-resolver config entries.

Fetches the public resolver list online (default: the DNSCrypt project's
public-resolvers.md), extracts DoH endpoints from the sdns:// stamps, and
prints 'ip|name' config entries for the doh-resolver INI.

Usage:
  update-servers.py --list              list DoH servers available online
  update-servers.py name1 name2 ...     test those servers and print the
                                        'servers = ...' config array to stdout
  update-servers.py --check DOMAIN [names ...]
                                        look up DOMAIN (A and AAAA) through
                                        the DoH servers and compare the IP
                                        addresses they return; all listed
                                        servers are checked if no names are
                                        given. Mismatches are reported; with
                                        --strict they cause a non-zero exit
                                        status as well.
  update-servers.py --latency DOMAIN [names ...]
                                        list DoH servers sorted by query
                                        latency for DOMAIN; all listed
                                        servers if no names are given
  update-servers.py --fastest N DOMAIN [names ...]
                                        print the 'servers = ...' config
                                        array of the N lowest-latency servers
                                        that return an answer for DOMAIN

Each config entry is 'ip|name' or 'ip|name|path'. The IP comes from the
stamp, so the resolver never needs ordinary DNS lookups. Endpoints are
tested with curl (HTTP/2, pinned to the stamped IP with TLS SNI set to the
real hostname) unless --no-test is given. Diagnostics go to stderr.
"""
import argparse
import base64
import ipaddress
import re
import socket
import struct
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor

DEFAULT_URL = ('https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers'
               '/master/v3/public-resolvers.md')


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


def make_query(name, qtype, qid=0x1234):
    qname = b''.join(bytes([len(l)]) + l.encode()
                     for l in name.split('.')) + b'\x00'
    return (struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0) + qname
            + struct.pack('>HH', qtype, 1))


def skip_name(data, off):
    while True:
        l = data[off]
        if l == 0:
            return off + 1
        if l & 0xC0 == 0xC0:
            return off + 2
        off += 1 + l


def parse_answers(data):
    """(rcode, [A records], [AAAA records]) from a DNS response."""
    if len(data) < 12:
        return None, [], []
    _qid, flags, qd, an, _ns, _ar = struct.unpack('>HHHHHH', data[:12])
    rcode = flags & 0xF
    off = 12
    a, aaaa = [], []
    try:
        for _ in range(qd):
            off = skip_name(data, off) + 4
        for _ in range(an):
            off = skip_name(data, off)
            typ, _cls, _ttl, rdlen = struct.unpack('>HHIH', data[off:off + 10])
            off += 10
            rdata = data[off:off + rdlen]
            off += rdlen
            if typ == 1 and rdlen == 4:
                a.append('.'.join(map(str, rdata)))
            elif typ == 28 and rdlen == 16:
                aaaa.append(socket.inet_ntop(socket.AF_INET6, rdata))
    except (IndexError, struct.error):
        return None, [], []
    return rcode, a, aaaa


def doh_request(url, ip, query, timeout=5):
    """POST a DNS query via curl (HTTP/2), pinned to ip. Returns (body, rtt
    in seconds) on HTTP 200, None on any failure."""
    u = urllib.parse.urlsplit(url)
    host = u.hostname
    cmd = ['curl', '-s', '--max-time', str(timeout),
           '-w', '%{http_code} %{time_total}', '-X', 'POST',
           '-H', 'Content-Type: application/dns-message',
           '-H', 'Accept: application/dns-message',
           '--data-binary', '@-']
    if ip:
        cmd += ['--resolve', '%s:%d:%s' % (host, u.port or 443, ip)]
    cmd.append(url)
    with tempfile.NamedTemporaryFile() as f:
        cmd += ['-o', f.name]
        try:
            res = subprocess.run(cmd, input=query, capture_output=True,
                                 timeout=timeout + 2)
        except Exception:
            return None
        parts = res.stdout.strip().rsplit(b' ', 1)
        if len(parts) != 2 or parts[0] != b'200':
            return None
        try:
            rtt = float(parts[1])
        except ValueError:
            return None
        f.seek(0)
        return f.read(), rtt


def doh_test(url, ip, query, timeout=5):
    """True if the DoH endpoint answers the query with HTTP 200."""
    return doh_request(url, ip, query, timeout) is not None


def fetch_list(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return r.read().decode('utf-8', 'replace')


def sections(md):
    """(name, body) pairs from the '## name' sections of the list."""
    out = []
    marks = list(re.finditer(r'(?m)^##[ \t]+(.+?)[ \t]*$', md))
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(md)
        out.append((m.group(1), md[m.end():end]))
    return out


def candidates_from_block(block):
    """(url, ip) DoH endpoint candidates found in a section body."""
    candidates = []
    for s in re.findall(r'sdns://(\S+)', block):
        try:
            d = base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
        except Exception:
            continue
        ip = first_ipv4(d)
        if not ip:
            continue  # no stamped IPv4: the resolver could not connect anyway
        for url in doh_urls_from_stamp(d):
            if (url, ip) not in candidates:
                candidates.append((url, ip))
    return candidates


def entry_for(url, ip):
    u = urllib.parse.urlsplit(url)
    path = u.path or '/dns-query'
    if path == '/dns-query':
        return '%s|%s' % (ip, u.hostname)
    return '%s|%s|%s' % (ip, u.hostname, path)


def ip_sort_key(s):
    fam = socket.AF_INET if '.' in s else socket.AF_INET6
    return socket.inet_pton(fam, s)


def is_sinkholed(answer_set):
    """True if a non-empty answer set consists only of loopback or
    unspecified addresses (127.0.0.1, 0.0.0.0, ::1, ::) — the signature
    of a sinkholing, i.e. bad, DNS server."""
    if not answer_set:
        return False
    for s in answer_set:
        try:
            ip = ipaddress.ip_address(s)
        except ValueError:
            return False
        if not (ip.is_loopback or ip.is_unspecified):
            return False
    return True


def fmt_set(s):
    return ' '.join(sorted(s, key=ip_sort_key)) or '-'


def system_reference(domain):
    """A and AAAA records from the system resolver, or (None, None)."""
    a, aaaa = set(), set()
    try:
        for fam, _t, _p, _cn, sa in socket.getaddrinfo(domain, None):
            if fam == socket.AF_INET:
                a.add(sa[0])
            elif fam == socket.AF_INET6:
                aaaa.add(sa[0])
    except OSError:
        return None, None
    return a, aaaa


def check_domain(secs, by_name, names, domain, strict):
    """Look up domain through the DoH servers and compare the answers.

    Each server's result is the union of the answers from its working
    endpoints; endpoints of one anycast server may legitimately return
    different IPs. Mismatches between servers or with the system DNS are
    reported; with strict, they also cause a non-zero exit status.
    """
    targets = names if names else [name for name, _body in secs]
    queries = {1: make_query(domain, 1), 28: make_query(domain, 28)}
    print('looking up %s (A and AAAA) through the DoH servers' % domain)
    # per_server: (name, ok endpoints, total, A union, AAAA union, agree,
    #              set of (A rcode, AAAA rcode))
    per_server = []
    ok = True
    for name in targets:
        body = by_name.get(name)
        if body is None:
            print('%s: not in the public list' % name, file=sys.stderr)
            ok = False
            continue
        cands = candidates_from_block(body)
        answers = []
        for url, ip in cands:
            ra = doh_request(url, ip, queries[1])
            rq = doh_request(url, ip, queries[28])
            if ra is None or rq is None:
                continue  # transport failure, not a DNS answer
            rcode_a, a, _aa = parse_answers(ra[0])
            rcode_q, _a2, qaaaa = parse_answers(rq[0])
            if rcode_a is None or rcode_q is None:
                continue  # unparseable response
            # a valid answer with an error rcode (e.g. NXDOMAIN from a
            # filtering server) is still a result worth comparing
            answers.append((set(a), set(qaaaa), rcode_a, rcode_q))
        if not answers:
            print('%-24s no working DoH endpoint' % name, file=sys.stderr)
            per_server.append((name, 0, len(cands), set(), set(), False,
                               set()))
            ok = False
            continue
        first = answers[0]
        agree = all(ans == first for ans in answers)
        union_a = set().union(*(ans[0] for ans in answers))
        union_aaaa = set().union(*(ans[1] for ans in answers))
        rcodes = set((ans[2], ans[3]) for ans in answers)
        per_server.append((name, len(answers), len(cands),
                           union_a, union_aaaa, agree, rcodes))
        notes = []
        if not agree:
            notes.append('endpoints differ')
        if rcodes != {(0, 0)}:
            if len(rcodes) == 1:
                notes.append('rcode=%d/%d' % next(iter(rcodes)))
            else:
                notes.append('mixed rcodes')
        print('%-24s A: %-40s AAAA: %-45s (%d/%d endpoints%s)'
              % (name, fmt_set(union_a), fmt_set(union_aaaa),
                 len(answers), len(cands),
                 (', ' + ', '.join(notes)) if notes else ''))
    ref_a, ref_aaaa = system_reference(domain)
    if ref_a is not None:
        print('%-24s A: %-40s AAAA: %-45s (system DNS reference)'
              % ('reference', fmt_set(ref_a), fmt_set(ref_aaaa)))

    answered = [p for p in per_server if p[1] > 0]
    if not answered:
        print('no server returned an answer', file=sys.stderr)
        return 1
    base = answered[0]
    for p in answered:
        if (p[3], p[4]) != (base[3], base[4]):
            print('MISMATCH: %s differs from %s' % (p[0], base[0]))
            if strict:
                ok = False
        if ref_a is not None and (p[3] != ref_a or p[4] != ref_aaaa):
            print('MISMATCH: %s differs from the system DNS' % p[0])
            if strict:
                ok = False
    return 0 if ok else 1


EndpointResult = namedtuple('EndpointResult',
                            'url ip rtt rcode_a a rcode_q aaaa')


def measure_servers(secs, by_name, names, domain, workers=16):
    """Query domain (A and AAAA) through the endpoints of the target servers
    concurrently. Returns (targets, bodies, results): targets are the server
    names to consider, bodies maps name to section body, and results maps
    name to a list of EndpointResult for endpoints that returned a parseable
    response (endpoint RTT is the mean of the A and AAAA query RTTs).
    """
    targets = names if names else [name for name, _body in secs]
    queries = (make_query(domain, 1), make_query(domain, 28))

    tasks = []
    bodies = {}
    for name in targets:
        body = by_name.get(name)
        if body is None:
            print('%s: not in the public list' % name, file=sys.stderr)
            continue
        bodies[name] = body
        for url, ip in candidates_from_block(body):
            tasks.append((name, url, ip))

    def work(task):
        name, url, ip = task
        ra = doh_request(url, ip, queries[0])
        rq = doh_request(url, ip, queries[1])
        if ra is None or rq is None:
            return task, None
        rcode_a, a, _aa = parse_answers(ra[0])
        rcode_q, _a2, qaaaa = parse_answers(rq[0])
        if rcode_a is None or rcode_q is None:
            return task, None
        rtt = (ra[1] + rq[1]) / 2
        return task, EndpointResult(url, ip, rtt, rcode_a, set(a),
                                    rcode_q, set(qaaaa))

    results = {name: [] for name in bodies}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for task, res in ex.map(work, tasks):
            if res is not None:
                results[task[0]].append(res)
    return targets, bodies, results


def latency_list(secs, by_name, names, domain):
    """List servers sorted by average query latency for domain."""
    targets, bodies, results = measure_servers(secs, by_name, names, domain)
    print('latency for %s (A and AAAA via DoH):' % domain)
    rows = []
    for name in targets:
        if name not in bodies:
            continue
        total = len(candidates_from_block(bodies[name]))
        eps = results[name]
        if not eps:
            rows.append((name, None, 0, total, False, False, set(), set()))
            continue
        avg = sum(e.rtt for e in eps) / len(eps)
        valid = any(e.rcode_a == 0 and (e.a or e.aaaa)
                    and not is_sinkholed(e.a | e.aaaa) for e in eps)
        answered = [e for e in eps if e.a or e.aaaa]
        sinkholed = bool(answered) and all(
            is_sinkholed(e.a | e.aaaa) for e in answered)
        union_a = set().union(*(e.a for e in eps))
        union_aaaa = set().union(*(e.aaaa for e in eps))
        rows.append((name, avg, len(eps), total, valid, sinkholed,
                     union_a, union_aaaa))
    rows.sort(key=lambda r: (r[1] is None, r[1] or 0))
    for name, avg, ok, total, valid, sinkholed, union_a, union_aaaa in rows:
        if avg is None:
            reason = ('no stamped IPv4 endpoint' if total == 0
                      else 'no response')
            print('%-28s %-8s (%d/%d endpoints, %s)'
                  % (name, '-', ok, total, reason))
        else:
            if valid:
                note = ''
            elif sinkholed:
                note = ', sinkholed (bad server)'
            else:
                note = ', no A/AAAA answer (filtered?)'
            print('%-28s %7.1f ms  A: %-32s AAAA: %-32s (%d/%d endpoints%s)'
                  % (name, avg * 1000, fmt_set(union_a), fmt_set(union_aaaa),
                     ok, total, note))
    return 0


def fastest_servers(secs, by_name, names, domain, count):
    """Print the config array of the count lowest-latency servers that
    return a real answer for domain. The ranked list goes to stderr.
    Servers whose answers are only NXDOMAIN/empty or sinkholed (loopback
    or unspecified addresses only) are ineligible."""
    targets, bodies, results = measure_servers(secs, by_name, names, domain)
    ranked = []
    for name in targets:
        if name not in bodies:
            continue
        # only endpoints that actually answer the domain for real count;
        # NXDOMAIN/filtering responses and sinkholed answers make a server
        # ineligible
        valid_eps = [e for e in results[name]
                     if e.rcode_a == 0 and (e.a or e.aaaa)
                     and not is_sinkholed(e.a | e.aaaa)]
        if not valid_eps:
            continue
        avg = sum(e.rtt for e in valid_eps) / len(valid_eps)
        ranked.append((avg, name, valid_eps))
    ranked.sort(key=lambda r: r[0])
    top = ranked[:count]
    for avg, name, eps in top:
        union_a = set().union(*(e.a for e in eps))
        union_aaaa = set().union(*(e.aaaa for e in eps))
        print('%-28s %7.1f ms  A: %-32s AAAA: %-32s (%d endpoint(s))'
              % (name, avg * 1000, fmt_set(union_a), fmt_set(union_aaaa),
                 len(eps)), file=sys.stderr)
    entries = []
    for _avg, _name, eps in top:
        for e in eps:
            entries.append(entry_for(e.url, e.ip))
    seen = set()
    uniq = []
    for e in entries:
        if e not in seen:
            seen.add(e)
            uniq.append(e)
    print('servers = %s' % ', '.join(uniq))
    return 0 if uniq else 1


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('names', nargs='*',
                    help='server names to configure (from --list)')
    ap.add_argument('--list', action='store_true',
                    help='list DoH servers available online')
    ap.add_argument('--check', metavar='DOMAIN',
                    help='look up DOMAIN through the DoH servers and compare '
                         'the IP addresses they return (all listed servers '
                         'if no names are given)')
    ap.add_argument('--strict', action='store_true',
                    help='with --check, exit non-zero when servers disagree '
                         'with each other or with the system DNS')
    ap.add_argument('--latency', metavar='DOMAIN',
                    help='list DoH servers sorted by query latency for '
                         'DOMAIN (all listed servers if no names are given)')
    ap.add_argument('--fastest', nargs=2, metavar=('N', 'DOMAIN'),
                    help='print the config array of the N lowest-latency '
                         'servers that return a real (non-sinkholed) answer '
                         'for DOMAIN')
    ap.add_argument('--url', default=DEFAULT_URL,
                    help='public-resolvers list URL (default: %(default)s)')
    ap.add_argument('--no-test', action='store_true',
                    help='skip curl testing of the endpoints')
    args = ap.parse_args()

    if not (args.list or args.names or args.check or args.latency
            or args.fastest):
        ap.error('nothing to do: pass server names, --list, --check, '
                 '--latency, or --fastest')

    try:
        md = fetch_list(args.url)
    except Exception as e:
        print('cannot fetch %s: %s' % (args.url, e), file=sys.stderr)
        return 1

    secs = sections(md)
    by_name = {}
    for name, body in secs:
        by_name.setdefault(name, body)

    if args.check:
        return check_domain(secs, by_name, args.names, args.check, args.strict)

    if args.latency:
        return latency_list(secs, by_name, args.names, args.latency)

    if args.fastest:
        try:
            count = int(args.fastest[0])
        except ValueError:
            ap.error('--fastest needs a positive integer count')
        if count < 1:
            ap.error('--fastest needs a positive integer count')
        return fastest_servers(secs, by_name, args.names, args.fastest[1],
                               count)

    if args.list:
        for name, body in secs:
            cands = candidates_from_block(body)
            if not cands:
                continue
            print('## %s' % name)
            for url, ip in cands:
                print('  %s' % entry_for(url, ip))
        return 0

    query = None if args.no_test else make_query('example.com', 1)
    entries = []
    for name in args.names:
        body = by_name.get(name)
        if body is None:
            print('%s: not in the public list' % name, file=sys.stderr)
            continue
        cands = candidates_from_block(body)
        ok = []
        for url, ip in cands:
            if args.no_test or doh_test(url, ip, query):
                ok.append((url, ip))
            else:
                print('%s: FAIL %s (ip %s)' % (name, url, ip), file=sys.stderr)
        for url, ip in ok:
            entries.append(entry_for(url, ip))
        print('%s: %d/%d DoH endpoint(s) working'
              % (name, len(ok), len(cands)), file=sys.stderr)

    seen = set()
    uniq = []
    for e in entries:
        if e not in seen:
            seen.add(e)
            uniq.append(e)
    print('servers = %s' % ', '.join(uniq))
    return 0 if uniq else 1


if __name__ == '__main__':
    sys.exit(main())
