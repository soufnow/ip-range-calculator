# IP Range Calculator

Convert between IP ranges and CIDR notation, list IPs in a range, check IP membership, and get detailed IP information.

**Online Calculator: [Entry To Cyber - IP Subnet Calculator](https://entrytocyber.com/ip-subnet-calculator.html)**

---

## Features

- Convert IP range to CIDR blocks
- Convert CIDR to IP range
- List all IPs in a range
- Check if IP is in range/CIDR
- Get detailed IP information (class, type, binary)

## Installation

```bash
git clone https://github.com/soufnow/ip-range-calculator.git
cd ip-range-calculator
```

No dependencies - Python 3.6+ only.

## Usage

### Convert Range to CIDR

```bash
python ip_range_calculator.py range2cidr 192.168.1.0 192.168.1.255
```

### Convert CIDR to Range

```bash
python ip_range_calculator.py cidr2range 10.0.0.0/8
```

### List IPs in Range

```bash
python ip_range_calculator.py list 192.168.1.1 192.168.1.10

# Increase limit
python ip_range_calculator.py list 10.0.0.0 10.0.0.255 -l 500
```

### Check IP Membership

```bash
# Check against CIDR
python ip_range_calculator.py check 192.168.1.50 192.168.1.0/24

# Check against range
python ip_range_calculator.py check 10.5.5.5 10.0.0.0-10.255.255.255
```

### Get IP Info

```bash
python ip_range_calculator.py info 8.8.8.8
```

## Example Output

### Range to CIDR
```
============================================================
              IP RANGE CALCULATOR
============================================================

  Start IP:      192.168.1.0
  End IP:        192.168.1.255
  Total IPs:     256

------------------------------------------------------------
  CIDR NOTATION
------------------------------------------------------------
  192.168.1.0/24       (256 addresses)

------------------------------------------------------------
  IP Subnet Calculator: https://entrytocyber.com/ip-subnet-calculator.html
  More tools: https://entrytocyber.com
============================================================
```

### IP Info
```
============================================================
              IP ADDRESS INFO
============================================================

  IP Address:    8.8.8.8
  Decimal:       134,744,072
  Hexadecimal:   0x8080808
  Binary:        00001000.00001000.00001000.00001000
  Class:         A
  Default Mask:  255.0.0.0
  Type:          Public

------------------------------------------------------------
  IP Subnet Calculator: https://entrytocyber.com/ip-subnet-calculator.html
  More tools: https://entrytocyber.com
============================================================
```

## Commands

| Command | Description |
|---------|-------------|
| `range2cidr` | Convert IP range to CIDR notation |
| `cidr2range` | Convert CIDR to IP range |
| `list` | List all IPs in a range |
| `check` | Check if IP is in range/CIDR |
| `info` | Get detailed IP information |

## Use Cases

- **Firewall Rules**: Convert ranges to CIDR for ACLs
- **Network Planning**: Understand IP allocations
- **Security Audits**: Check if IPs fall within allowed ranges
- **CCNA Studies**: Practice IP range calculations

## Related Tools

- [IP Subnet Calculator](https://entrytocyber.com/ip-subnet-calculator.html) - Online subnet calculations
- [VLSM Calculator](https://github.com/soufnow/vlsm-calculator) - Variable length subnetting
- [Subnet Calculator](https://github.com/soufnow/subnet-calculator) - Basic subnetting
- [Entry To Cyber](https://entrytocyber.com) - Cybersecurity resources

## Author

**Soufiane Taoufik** - [entrytocyber.com](https://entrytocyber.com)

## License

MIT License
