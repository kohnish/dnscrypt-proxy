#!/usr/bin/env python3
"""Latency comparison between running DNS resolvers.

Usage: latency_test.py name=port [name=port ...] [--sequential N] [--concurrent M]

Each resolver gets the same workloads against 127.0.0.1:
  --sequential N   N queries sent one at a time, each answered before the next
  --concurrent M   M queries sent at once, each from its own UDP socket

All query names are unique so response caches never hit. One warmup query
per resolver is discarded before measuring. Reports RTT statistics in
milliseconds plus a comparison table. Queries that time out count as
timeouts and are excluded from averages.
"""
import select
import socket
import struct
import sys
import time


def make_query(name, qid):
    header = struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0)
    qname = b''.join(bytes([len(l)]) + l.encode() for l in name.split('.')) + b'\x00'
    return header + qname + struct.pack('>HH', 1, 1)


def sequential(port, count, tag):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5.0)
    rtts = []
    try:
        sock.sendto(make_query('lat-warm-%s.example.com' % tag, 0x0FFF),
                    ('127.0.0.1', port))
        try:
            sock.recvfrom(4096)  # warmup, discarded
        except socket.timeout:
            pass
        for i in range(count):
            qid = 0x2000 + i
            t0 = time.monotonic()
            sock.sendto(make_query('lat-seq-%s-%d.example.com' % (tag, i), qid),
                        ('127.0.0.1', port))
            try:
                while True:
                    data, _ = sock.recvfrom(4096)
                    if struct.unpack('>H', data[:2])[0] == qid:
                        break
            except socket.timeout:
                rtts.append(None)
                continue
            rtts.append((time.monotonic() - t0) * 1000)
    finally:
        sock.close()
    return rtts


def concurrent(port, count, tag, timeout=15.0):
    socks = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(count)]
    pending = {}
    t0 = time.monotonic()
    for i, s in enumerate(socks):
        qid = 0x4000 + i
        s.setblocking(False)
        s.sendto(make_query('lat-conc-%s-%d.example.com' % (tag, i), qid),
                 ('127.0.0.1', port))
        pending[s] = (qid, i)
    rtts = [None] * count
    deadline = t0 + timeout
    while pending:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        readable, _, _ = select.select(list(pending), [], [], left)
        if not readable:
            break
        for s in readable:
            qid, i = pending[s]
            try:
                data, _ = s.recvfrom(4096)
            except BlockingIOError:
                continue
            if struct.unpack('>H', data[:2])[0] != qid:
                continue
            rtts[i] = (time.monotonic() - t0) * 1000
            del pending[s]
    total = (time.monotonic() - t0) * 1000
    for s in socks:
        s.close()
    return rtts, total


def stats(rtts):
    vals = [r for r in rtts if r is not None]
    timeouts = len(rtts) - len(vals)
    if not vals:
        return None, None, None, timeouts
    return sum(vals) / len(vals), min(vals), max(vals), timeouts


def main():
    sequential_n, concurrent_n = 15, 30
    resolvers = []
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == '--sequential':
            sequential_n = int(args[i + 1])
            i += 2
        elif args[i] == '--concurrent':
            concurrent_n = int(args[i + 1])
            i += 2
        elif '=' in args[i]:
            name, port = args[i].split('=')
            resolvers.append((name, int(port)))
            i += 1
        else:
            print(__doc__)
            return 2
    if not resolvers:
        print(__doc__)
        return 2
    header = ('%-8s | %7s %7s %7s | %7s %7s %7s %8s %4s' %
              ('resolver', 'seq avg', 'seq min', 'seq max',
               'conc avg', 'conc min', 'conc max', 'conc total', 'to'))
    print(header)
    print('-' * len(header))
    for name, port in resolvers:
        seq = sequential(port, sequential_n, name)
        conc, total = concurrent(port, concurrent_n, name)
        sa, smin, smax, sto = stats(seq)
        ca, cmin, cmax, cto = stats(conc)

        def fmt(v):
            return '%7.1f' % v if v is not None else '   -   '

        print('%-8s | %s %s %s | %s %s %s %8.1f %4d' % (
            name, fmt(sa), fmt(smin), fmt(smax),
            fmt(ca), fmt(cmin), fmt(cmax), total, sto + cto))
    return 0


if __name__ == '__main__':
    sys.exit(main())
