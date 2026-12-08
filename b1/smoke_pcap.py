"""Write a tiny benign DNS capture to disk; it never opens a socket."""
import argparse
import ipaddress
import struct
from pathlib import Path

from b1.fixtures import START


def ip_checksum(data):
    total = sum(struct.unpack('!10H', data))
    total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def frame(sender, receiver, sport, dport, dns, response):
    source_ip = ipaddress.IPv4Address(sender).packed
    dest_ip = ipaddress.IPv4Address(receiver).packed
    source_mac = bytes.fromhex('020000000001')
    dest_mac = bytes.fromhex('020000000002')
    if response:
        source_mac, dest_mac = dest_mac, source_mac
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 28 + len(dns), 1 + response,
                     0, 64, 17, 0, source_ip, dest_ip)
    ip = ip[:10] + struct.pack('!H', ip_checksum(ip)) + ip[12:]
    udp = struct.pack('!HHHH', sport, dport, 8 + len(dns), 0)
    return dest_mac + source_mac + b'\x08\x00' + ip + udp + dns


def write_pcap(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    name = b'\x06health\x07example\x00'
    question = name + struct.pack('!HH', 1, 1)
    query = struct.pack('!6H', 1, 0x0100, 1, 0, 0, 0) + question
    answer = (struct.pack('!6H', 1, 0x8180, 1, 1, 0, 0) + question +
              b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + bytes([192, 0, 2, 80]))
    packets = (frame('192.0.2.1', '198.51.100.1', 53000, 53, query, False),
               frame('198.51.100.1', '192.0.2.1', 53, 53000, answer, True))
    with path.open('wb') as stream:
        stream.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for index, packet in enumerate(packets):
            stream.write(struct.pack('<IIII', START, index * 10000, len(packet), len(packet)))
            stream.write(packet)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=Path('out/smoke.pcap'))
    write_pcap(parser.parse_args().out)
