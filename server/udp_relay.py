#!/usr/bin/env python3
"""Forward fixed, encrypted UDP endpoints. No VPN keys are needed here."""
import argparse
import ipaddress
import json
from pathlib import Path
import shutil
import subprocess

CONFIG = Path('/etc/myvpn/udp-relay.json')
CHAINS = [('nat', 'PREROUTING', 'MYVPN_RELAY_IN'),
          ('nat', 'POSTROUTING', 'MYVPN_RELAY_OUT'),
          ('filter', 'FORWARD', 'MYVPN_RELAY_FWD')]


def validate(config):
    if not isinstance(config, dict):
        raise ValueError('invalid relay configuration')
    required = {'listen', 'endpoints'} if 'endpoints' in config else {'listen', 'target', 'ports'}
    if not required <= set(config) or set(config) - required - {'localAddress'}:
        raise ValueError('invalid relay configuration')

    def public_ipv4(value):
        if not isinstance(value, str):
            raise ValueError('relay endpoints must be public IPv4')
        address = ipaddress.ip_address(value)
        if address.version != 4 or not address.is_global or address.is_multicast:
            raise ValueError('relay endpoints must be public IPv4')

    def port(value):
        if type(value) is not int or not 1 <= value <= 65535:
            raise ValueError('invalid UDP port')

    public_ipv4(config['listen'])
    if 'localAddress' in config:
        if not isinstance(config['localAddress'], str):
            raise ValueError('invalid local relay address')
        address = ipaddress.ip_address(config['localAddress'])
        private_ranges = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
        if (address.version != 4 or address.is_multicast or not (address.is_global or any(
                address in ipaddress.ip_network(network) for network in private_ranges))):
            raise ValueError('local relay address must be public or RFC1918 IPv4')
    if 'endpoints' in config:
        entries = config['endpoints']
        if not isinstance(entries, list) or not 2 <= len(entries) <= 8:
            raise ValueError('expected two to eight fixed UDP endpoints')
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {'listenPort', 'target', 'targetPort'}:
                raise ValueError('invalid UDP endpoint')
            public_ipv4(entry['target'])
            port(entry['listenPort'])
            port(entry['targetPort'])
        if len({e['listenPort'] for e in entries}) != len(entries):
            raise ValueError('duplicate incoming UDP ports')
    else:
        public_ipv4(config['target'])
        if not isinstance(config['ports'], list) or len(config['ports']) not in (2, 3):
            raise ValueError('expected two or three remote UDP endpoints')
        for pair in config['ports']:
            if not isinstance(pair, list) or len(pair) != 2:
                raise ValueError('invalid UDP port pair')
            for value in pair:
                port(value)
        if any(len({pair[i] for pair in config['ports']}) != len(config['ports']) for i in [0, 1]):
            raise ValueError('duplicate UDP ports')
    for _, target, _ in endpoints(config):
        if target in {config['listen'], config.get('localAddress')}:
            raise ValueError('relay target must be remote')
    return config


def endpoints(config):
    if 'endpoints' in config:
        return [(e['listenPort'], e['target'], e['targetPort']) for e in config['endpoints']]
    return [(incoming, config['target'], outgoing) for incoming, outgoing in config['ports']]


def rules(config):
    validate(config)
    # One-to-one cloud NAT delivers packets to the VM's private interface address.
    # Conntrack and SNAT must use that address, rather than its public mapping.
    listen = config.get('localAddress', config['listen'])
    for incoming, target, outgoing in endpoints(config):
        original = ['-m', 'conntrack', '--ctdir', 'ORIGINAL', '--ctorigdst', listen, '--ctorigdstport', str(incoming)]
        reply = ['-m', 'conntrack', '--ctdir', 'REPLY', '--ctorigdst', listen, '--ctorigdstport', str(incoming)]
        yield 'nat', 'MYVPN_RELAY_IN', ['-d', listen, '-p', 'udp', '--dport', str(incoming), '-j', 'DNAT', '--to-destination', f'{target}:{outgoing}']
        yield 'nat', 'MYVPN_RELAY_OUT', ['-d', target, '-p', 'udp', '--dport', str(outgoing), *original, '-j', 'SNAT', '--to-source', listen]
        yield 'filter', 'MYVPN_RELAY_FWD', ['-d', target, '-p', 'udp', '--dport', str(outgoing), *original, '-j', 'ACCEPT']
        yield 'filter', 'MYVPN_RELAY_FWD', ['-s', target, '-p', 'udp', '--sport', str(outgoing), *reply, '-j', 'ACCEPT']


def ipt(*args, check=True):
    return subprocess.run(['iptables', '-w', '10', *args], check=check, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def start(config):
    validate(config)
    subprocess.run(['sysctl', '-q', '-w', 'net.ipv4.ip_forward=1'], check=True)
    for table, parent, chain in CHAINS:
        ipt('-t', table, '-N', chain, check=False)
        ipt('-t', table, '-F', chain)
    for table, chain, rule in rules(config):
        ipt('-t', table, '-A', chain, *rule)
    for table, parent, chain in CHAINS:
        if ipt('-t', table, '-C', parent, '-j', chain, check=False).returncode:
            ipt('-t', table, '-I', parent, '1', '-j', chain)


def stop():
    for table, parent, chain in CHAINS:
        while not ipt('-t', table, '-C', parent, '-j', chain, check=False).returncode:
            ipt('-t', table, '-D', parent, '-j', chain)
        ipt('-t', table, '-F', chain, check=False)
        ipt('-t', table, '-X', chain, check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['install', 'start', 'stop'])
    parser.add_argument('--listen')
    parser.add_argument('--local-address', help='Interface IPv4 when the public listen address is mapped by cloud NAT')
    parser.add_argument('--target')
    parser.add_argument('--target-ports', nargs='+', type=int)
    parser.add_argument('--listen-ports', nargs='+', type=int, help='Defaults to 10443, 10444, ...')
    parser.add_argument('--config', type=Path, help='Install a JSON configuration with fixed endpoints for multiple exit servers')
    args = parser.parse_args()
    if args.config is not None and (args.action != 'install' or any(value is not None for value in (
            args.listen, args.local_address, args.target, args.target_ports, args.listen_ports))):
        parser.error('--config requires install and cannot be combined with endpoint flags')
    if args.action == 'stop':
        stop()
        return
    if args.action == 'install':
        if args.config is not None:
            config = json.loads(args.config.read_text())
        else:
            outgoing = args.target_ports or []
            incoming = args.listen_ports if args.listen_ports is not None else [10443+i for i in range(len(outgoing))]
            if len(incoming) != len(outgoing):
                parser.error('listen and target port counts must match')
            config = {'listen': args.listen, 'target': args.target,
                      'ports': [list(pair) for pair in zip(incoming, outgoing)]}
            if args.local_address is not None:
                config['localAddress'] = args.local_address
        validate(config)
        CONFIG.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        CONFIG.write_text(json.dumps(config, indent=2)+'\n')
        CONFIG.chmod(0o600)
        Path('/etc/sysctl.d/90-myvpn-udp-relay.conf').write_text('net.ipv4.ip_forward=1\n')
        destination = Path('/usr/local/lib/myvpn/udp_relay.py')
        destination.parent.mkdir(parents=True, exist_ok=True)
        if Path(__file__).resolve() != destination:
            shutil.copyfile(__file__, destination)
        destination.chmod(0o755)
        Path('/etc/systemd/system/myvpn-udp-relay.service').write_text('''[Unit]
Description=MyVPN fixed UDP relay
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 /usr/local/lib/myvpn/udp_relay.py start
ExecStop=/usr/bin/python3 /usr/local/lib/myvpn/udp_relay.py stop

[Install]
WantedBy=multi-user.target
''')
        subprocess.run(['systemctl', 'daemon-reload'], check=True)
        subprocess.run(['systemctl', 'enable', 'myvpn-udp-relay'], check=True)
        subprocess.run(['systemctl', 'restart', 'myvpn-udp-relay'], check=True)
    else:
        start(json.loads(CONFIG.read_text()))


if __name__ == '__main__':
    main()
