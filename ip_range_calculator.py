#!/usr/bin/env python3
"""
IP Range Calculator - Convert between IP ranges and CIDR, list IPs, check membership.

Author: Soufiane Taoufik
Website: https://entrytocyber.com
IP Subnet Calculator: https://entrytocyber.com/ip-subnet-calculator.html
"""

import argparse
import sys
import math
from typing import List, Tuple, Generator


def ip_to_int(ip: str) -> int:
    """Convert IP address to integer."""
    octets = [int(x) for x in ip.strip().split('.')]
    if len(octets) != 4 or not all(0 <= o <= 255 for o in octets):
        raise ValueError(f"Invalid IP address: {ip}")
    return (octets[0] << 24) + (octets[1] << 16) + (octets[2] << 8) + octets[3]


def int_to_ip(num: int) -> str:
    """Convert integer to IP address."""
    return f"{(num >> 24) & 255}.{(num >> 16) & 255}.{(num >> 8) & 255}.{num & 255}"


def cidr_to_range(cidr: str) -> Tuple[str, str, int]:
    """Convert CIDR notation to IP range."""
    ip, prefix = cidr.strip().split('/')
    prefix = int(prefix)

    ip_int = ip_to_int(ip)
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF

    network = ip_int & mask
    broadcast = network | (~mask & 0xFFFFFFFF)

    return int_to_ip(network), int_to_ip(broadcast), 2 ** (32 - prefix)


def range_to_cidrs(start_ip: str, end_ip: str) -> List[str]:
    """Convert IP range to list of CIDR blocks."""
    start = ip_to_int(start_ip)
    end = ip_to_int(end_ip)

    if start > end:
        start, end = end, start

    cidrs = []

    while start <= end:
        # Find the largest block that fits
        max_size = 32

        while max_size > 0:
            mask = (0xFFFFFFFF << (32 - max_size + 1)) & 0xFFFFFFFF
            if (start & mask) != start:
                break
            max_size -= 1

        # Find the largest block that doesn't exceed the end
        while max_size <= 32:
            block_size = 2 ** (32 - max_size)
            if start + block_size - 1 <= end:
                break
            max_size += 1

        cidrs.append(f"{int_to_ip(start)}/{max_size}")
        start += 2 ** (32 - max_size)

    return cidrs


def list_ips(start_ip: str, end_ip: str, limit: int = 256) -> Generator[str, None, None]:
    """Generate list of IPs in range."""
    start = ip_to_int(start_ip)
    end = ip_to_int(end_ip)

    if start > end:
        start, end = end, start

    count = 0
    current = start

    while current <= end and count < limit:
        yield int_to_ip(current)
        current += 1
        count += 1


def ip_in_range(ip: str, start_ip: str, end_ip: str) -> bool:
    """Check if IP is within range."""
    ip_int = ip_to_int(ip)
    start = ip_to_int(start_ip)
    end = ip_to_int(end_ip)

    if start > end:
        start, end = end, start

    return start <= ip_int <= end


def ip_in_cidr(ip: str, cidr: str) -> bool:
    """Check if IP is within CIDR block."""
    start, end, _ = cidr_to_range(cidr)
    return ip_in_range(ip, start, end)


def get_ip_info(ip: str) -> dict:
    """Get detailed information about an IP."""
    ip_int = ip_to_int(ip)
    first_octet = (ip_int >> 24) & 255

    # Determine class
    if first_octet < 128:
        ip_class = "A"
        default_mask = "255.0.0.0"
        default_cidr = 8
    elif first_octet < 192:
        ip_class = "B"
        default_mask = "255.255.0.0"
        default_cidr = 16
    elif first_octet < 224:
        ip_class = "C"
        default_mask = "255.255.255.0"
        default_cidr = 24
    elif first_octet < 240:
        ip_class = "D (Multicast)"
        default_mask = "N/A"
        default_cidr = None
    else:
        ip_class = "E (Reserved)"
        default_mask = "N/A"
        default_cidr = None

    # Check if private
    is_private = (
        (ip_int >> 24) == 10 or  # 10.0.0.0/8
        ((ip_int >> 20) == (172 << 4) + 1) or  # 172.16.0.0/12
        ((ip_int >> 16) == (192 << 8) + 168) or  # 192.168.0.0/16
        ((ip_int >> 24) == 127)  # 127.0.0.0/8 (loopback)
    )

    # Binary representation
    binary = '.'.join(format((ip_int >> (24 - i*8)) & 255, '08b') for i in range(4))

    return {
        'ip': ip,
        'decimal': ip_int,
        'binary': binary,
        'hex': hex(ip_int),
        'class': ip_class,
        'default_mask': default_mask,
        'default_cidr': default_cidr,
        'is_private': is_private,
        'type': 'Private' if is_private else 'Public'
    }


def display_range_info(start: str, end: str, cidrs: List[str]) -> None:
    """Display IP range information."""
    start_int = ip_to_int(start)
    end_int = ip_to_int(end)
    total = end_int - start_int + 1

    print("\n" + "=" * 60)
    print("              IP RANGE CALCULATOR")
    print("=" * 60)

    print(f"\n  Start IP:      {start}")
    print(f"  End IP:        {end}")
    print(f"  Total IPs:     {total:,}")

    print("\n" + "-" * 60)
    print("  CIDR NOTATION")
    print("-" * 60)

    for cidr in cidrs:
        first, last, count = cidr_to_range(cidr)
        print(f"  {cidr:<20} ({count:,} addresses)")

    if len(cidrs) > 1:
        print(f"\n  Note: Range requires {len(cidrs)} CIDR blocks")

    print("\n" + "-" * 60)
    print("  IP Subnet Calculator: https://entrytocyber.com/ip-subnet-calculator.html")
    print("  More tools: https://entrytocyber.com")
    print("=" * 60 + "\n")


def display_cidr_info(cidr: str) -> None:
    """Display CIDR block information."""
    start, end, total = cidr_to_range(cidr)

    print("\n" + "=" * 60)
    print("              IP RANGE CALCULATOR")
    print("=" * 60)

    print(f"\n  CIDR:          {cidr}")
    print(f"  Start IP:      {start}")
    print(f"  End IP:        {end}")
    print(f"  Total IPs:     {total:,}")
    print(f"  Usable Hosts:  {max(0, total - 2):,}")

    print("\n" + "-" * 60)
    print("  IP Subnet Calculator: https://entrytocyber.com/ip-subnet-calculator.html")
    print("  More tools: https://entrytocyber.com")
    print("=" * 60 + "\n")


def display_ip_info(info: dict) -> None:
    """Display IP address information."""
    print("\n" + "=" * 60)
    print("              IP ADDRESS INFO")
    print("=" * 60)

    print(f"\n  IP Address:    {info['ip']}")
    print(f"  Decimal:       {info['decimal']:,}")
    print(f"  Hexadecimal:   {info['hex']}")
    print(f"  Binary:        {info['binary']}")
    print(f"  Class:         {info['class']}")
    print(f"  Default Mask:  {info['default_mask']}")
    print(f"  Type:          {info['type']}")

    print("\n" + "-" * 60)
    print("  IP Subnet Calculator: https://entrytocyber.com/ip-subnet-calculator.html")
    print("  More tools: https://entrytocyber.com")
    print("=" * 60 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="IP Range Calculator - Convert ranges to CIDR and more",
        epilog="IP Subnet Calculator: https://entrytocyber.com/ip-subnet-calculator.html"
    )

    subparsers = parser.add_subparsers(dest='command', help='Commands')

    # range2cidr command
    r2c = subparsers.add_parser('range2cidr', help='Convert IP range to CIDR')
    r2c.add_argument('start', help='Start IP address')
    r2c.add_argument('end', help='End IP address')

    # cidr2range command
    c2r = subparsers.add_parser('cidr2range', help='Convert CIDR to IP range')
    c2r.add_argument('cidr', help='CIDR notation (e.g., 192.168.1.0/24)')

    # list command
    lst = subparsers.add_parser('list', help='List IPs in range')
    lst.add_argument('start', help='Start IP address')
    lst.add_argument('end', help='End IP address')
    lst.add_argument('-l', '--limit', type=int, default=256, help='Max IPs to list')

    # check command
    chk = subparsers.add_parser('check', help='Check if IP is in range/CIDR')
    chk.add_argument('ip', help='IP to check')
    chk.add_argument('range', help='CIDR or start-end range')

    # info command
    inf = subparsers.add_parser('info', help='Get IP address info')
    inf.add_argument('ip', help='IP address')

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        print("\nExamples:")
        print("  python ip_range_calculator.py range2cidr 192.168.1.0 192.168.1.255")
        print("  python ip_range_calculator.py cidr2range 10.0.0.0/8")
        print("  python ip_range_calculator.py list 192.168.1.1 192.168.1.10")
        print("  python ip_range_calculator.py check 192.168.1.50 192.168.1.0/24")
        print("  python ip_range_calculator.py info 8.8.8.8")
        return

    try:
        if args.command == 'range2cidr':
            cidrs = range_to_cidrs(args.start, args.end)
            display_range_info(args.start, args.end, cidrs)

        elif args.command == 'cidr2range':
            display_cidr_info(args.cidr)

        elif args.command == 'list':
            start_int = ip_to_int(args.start)
            end_int = ip_to_int(args.end)
            total = abs(end_int - start_int) + 1

            print(f"\nIPs in range {args.start} - {args.end} ({total:,} total):\n")
            for ip in list_ips(args.start, args.end, args.limit):
                print(f"  {ip}")

            if total > args.limit:
                print(f"\n  ... and {total - args.limit:,} more (use -l to increase limit)")
            print()

        elif args.command == 'check':
            if '/' in args.range:
                result = ip_in_cidr(args.ip, args.range)
                range_str = args.range
            elif '-' in args.range:
                start, end = args.range.split('-')
                result = ip_in_range(args.ip, start.strip(), end.strip())
                range_str = args.range
            else:
                print("Error: Range must be CIDR (x.x.x.x/y) or range (x.x.x.x-y.y.y.y)")
                sys.exit(1)

            print(f"\n  {args.ip} is {'IN' if result else 'NOT IN'} {range_str}\n")

        elif args.command == 'info':
            info = get_ip_info(args.ip)
            display_ip_info(info)

    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
