#!/usr/bin/env python3
"""Functional tests for doh-resolver. Usage: run_tests.py [port]"""
import socket
import struct
import sys

HOST = '127.0.0.1'
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 5353


def make_query(name, qtype, qid):
    header = struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0)
    qname = b''.join(bytes([len(l)]) + l.encode() for l in name.split('.')) + b'\x00'
    return header + qname + struct.pack('>HH', qtype, 1)


def skip_name(data, off):
    while True:
        l = data[off]
        if l == 0:
            return off + 1
        if l & 0xC0 == 0xC0:
            return off + 2
        off += 1 + l


def parse(data):
    qid, flags, qd, an, ns, ar = struct.unpack('>HHHHHH', data[:12])
    rcode = flags & 0xF
    off = 12
    for _ in range(qd):
        off = skip_name(data, off) + 4
    out = []
    for _ in range(an):
        off = skip_name(data, off)
        typ, cls, ttl, rdlen = struct.unpack('>HHIH', data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if typ == 1 and rdlen == 4:
            out.append('.'.join(map(str, rdata)))
        elif typ == 28 and rdlen == 16:
            out.append(':'.join('%x' % struct.unpack('>H', rdata[i:i + 2])[0]
                                for i in range(0, 16, 2)))
        else:
            out.append('type%d' % typ)
    return rcode, out


def udp_query(name, qtype, timeout=8.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    qid = 0x1234
    sock.sendto(make_query(name, qtype, qid), (HOST, PORT))
    data, _ = sock.recvfrom(4096)
    sock.close()
    assert struct.unpack('>H', data[:2])[0] == qid, 'ID mismatch'
    return parse(data)


def tcp_query(name, qtype, timeout=8.0):
    sock = socket.create_connection((HOST, PORT), timeout=timeout)
    q = make_query(name, qtype, 0x4321)
    sock.sendall(struct.pack('>H', len(q)) + q)
    hdr = sock.recv(2)
    ln = struct.unpack('>H', hdr)[0]
    data = b''
    while len(data) < ln:
        chunk = sock.recv(ln - len(data))
        if not chunk:
            break
        data += chunk
    sock.close()
    return parse(data)


def main():
    failures = 0

    rcode, answers = udp_query('github.com', 1)
    ok = rcode == 0 and any(a.count('.') == 3 for a in answers)
    print('TEST 1: UDP A github.com ->', (rcode, answers), 'OK' if ok else 'FAIL')
    failures += not ok

    rcode, answers = udp_query('example.com', 28)
    ok = rcode == 0 and any(':' in a for a in answers)
    print('TEST 2: UDP AAAA example.com ->', (rcode, answers), 'OK' if ok else 'FAIL')
    failures += not ok

    rcode, answers = tcp_query('example.com', 1)
    ok = rcode == 0 and any(a.count('.') == 3 for a in answers)
    print('TEST 3: TCP A example.com ->', (rcode, answers), 'OK' if ok else 'FAIL')
    failures += not ok

    ok_count = 0
    for i in range(10):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(8.0)
        id_a = 0x1000 + i * 2
        id_aaaa = id_a + 1
        sock.sendto(make_query('github.com', 1, id_a), (HOST, PORT))
        sock.sendto(make_query('github.com', 28, id_aaaa), (HOST, PORT))
        got = set()
        try:
            while len(got) < 2:
                data, _ = sock.recvfrom(4096)
                rid = struct.unpack('>H', data[:2])[0]
                if rid == id_a:
                    got.add('A')
                elif rid == id_aaaa:
                    got.add('AAAA')
        except socket.timeout:
            pass
        sock.close()
        if len(got) == 2:
            ok_count += 1
        else:
            print('  burst iteration %d got %s' % (i, got or 'NONE'))
    ok = ok_count == 10
    print('TEST 4: back-to-back A+AAAA burst: %d/10 complete %s'
          % (ok_count, 'OK' if ok else 'FAIL'))
    failures += not ok

    print('RESULT:', 'PASS' if failures == 0 else '%d FAILURES' % failures)
    return 0 if failures == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
