import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('udp_relay', Path(__file__).resolve().parents[1] / 'server/udp_relay.py')
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)


class RelayTests(unittest.TestCase):
    def sample(self):
        return {'listen': '8.8.8.8', 'target': '1.1.1.1', 'ports': [[10443,443],[10444,29426],[10445,53685]]}

    def test_only_fixed_udp_endpoints_are_forwarded(self):
        rules = list(relay.rules(self.sample()))
        self.assertEqual(len(rules), 12)
        for table, chain, rule in rules:
            self.assertIn('udp', rule)
            self.assertIn('1.1.1.1', ' '.join(rule))
            if chain != 'MYVPN_RELAY_IN':
                self.assertIn('--ctorigdst', rule)
                self.assertIn('--ctorigdstport', rule)
        self.assertTrue(all('DNAT' in rule and '8.8.8.8' in rule for _,chain,rule in rules if chain == 'MYVPN_RELAY_IN'))

    def test_two_protocol_relay_preserves_fixed_target_guards(self):
        config = self.sample()
        config['ports'] = [[443, 443], [8443, 54970]]
        rules = list(relay.rules(config))
        self.assertEqual(len(rules), 8)
        for table, chain, rule in rules:
            self.assertIn('udp', rule)
            self.assertIn('1.1.1.1', ' '.join(rule))
            if chain != 'MYVPN_RELAY_IN':
                self.assertIn('--ctorigdst', rule)
                self.assertIn('--ctorigdstport', rule)
        self.assertEqual([r[r.index('--dport')+1] for _, c, r in rules if c == 'MYVPN_RELAY_IN'], ['443', '8443'])
        self.assertEqual([r[r.index('--to-destination')+1] for _, c, r in rules if c == 'MYVPN_RELAY_IN'], ['1.1.1.1:443', '1.1.1.1:54970'])

    def test_rejects_local_destinations_duplicates_and_boolean_ports(self):
        for field,value in [('target','127.0.0.1'),('target','8.8.8.8'),('target','224.0.0.1'),('listen','224.0.0.1'),('listen','::1'),('ports',[[10443,443]]),
                            ('ports',[[True,443],[10444,29426],[10445,53685]]),
                            ('ports',[[10443,443],[10443,29426],[10445,53685]])]:
            config=self.sample();config[field]=value
            with self.assertRaises(ValueError): relay.validate(config)

    def test_cloud_nat_matches_private_destination_and_preserves_target_guards(self):
        config = self.sample()
        config['localAddress'] = '10.130.0.30'
        config['ports'] = [[443, 443], [8443, 54970]]
        rules = list(relay.rules(config))
        for _, chain, rule in rules:
            self.assertNotIn(config['listen'], rule)
            if chain == 'MYVPN_RELAY_IN':
                self.assertEqual(rule[rule.index('-d') + 1], '10.130.0.30')
                self.assertTrue(rule[rule.index('--to-destination') + 1].startswith('1.1.1.1:'))
            else:
                self.assertEqual(rule[rule.index('--ctorigdst') + 1], '10.130.0.30')
                self.assertIn('--ctorigdstport', rule)
                self.assertIn('1.1.1.1', rule)
            if chain == 'MYVPN_RELAY_OUT':
                self.assertEqual(rule[rule.index('--to-source') + 1], '10.130.0.30')

    def test_cloud_nat_rejects_non_unicast_and_unexpected_local_addresses(self):
        for address in ['127.0.0.1', '0.0.0.0', '169.254.169.254', '224.0.0.1', '::1', '1.1.1.1']:
            config = self.sample()
            config['localAddress'] = address
            with self.subTest(address=address), self.assertRaises(ValueError):
                relay.validate(config)

    def multi_exit(self):
        return {'listen': '8.8.8.8', 'localAddress': '10.130.0.30', 'endpoints': [
            {'listenPort': 443, 'target': '1.1.1.1', 'targetPort': 443},
            {'listenPort': 8443, 'target': '1.1.1.1', 'targetPort': 54970},
            {'listenPort': 10443, 'target': '9.9.9.9', 'targetPort': 443},
            {'listenPort': 18443, 'target': '9.9.9.9', 'targetPort': 8443},
        ]}

    def test_multiple_exits_keep_destination_and_connection_guards(self):
        config = self.multi_exit()
        rules = list(relay.rules(config))
        self.assertEqual(len(rules), 16)
        # Both exits accept UDP 443; incoming ports select their fixed destinations.
        expected = [('443', '1.1.1.1:443'), ('8443', '1.1.1.1:54970'),
                    ('10443', '9.9.9.9:443'), ('18443', '9.9.9.9:8443')]
        actual = [(r[r.index('--dport')+1], r[r.index('--to-destination')+1])
                  for _, chain, r in rules if chain == 'MYVPN_RELAY_IN']
        self.assertEqual(actual, expected)
        for index, endpoint in enumerate(config['endpoints']):
            for _, chain, rule in rules[index*4:(index+1)*4]:
                self.assertIn('udp', rule)
                self.assertNotIn(config['listen'], rule)
                if chain != 'MYVPN_RELAY_IN':
                    self.assertIn(endpoint['target'], rule)
                    self.assertEqual(rule[rule.index('--ctorigdst')+1], config['localAddress'])
                    self.assertEqual(rule[rule.index('--ctorigdstport')+1], str(endpoint['listenPort']))
                    direction = 'REPLY' if '-s' in rule else 'ORIGINAL'
                    self.assertEqual(rule[rule.index('--ctdir')+1], direction)
                if chain == 'MYVPN_RELAY_OUT':
                    self.assertEqual(rule[rule.index('--to-source')+1], config['localAddress'])

    def test_invalid_multi_exit_config_cannot_change_firewall(self):
        import copy
        invalid = []
        for value in [[], self.multi_exit()['endpoints'] * 3, {}, None]:
            config = self.multi_exit(); config['endpoints'] = value; invalid.append(config)
        for key, value in [('listenPort', True), ('listenPort', 0), ('targetPort', 65536),
                           ('target', '127.0.0.1'), ('target', '224.0.0.1'), ('target', '8.8.8.8'),
                           ('target', '10.130.0.30'), ('target', 16843009), ('extra', 443)]:
            config = copy.deepcopy(self.multi_exit())
            config['endpoints'][0][key] = value; invalid.append(config)
        config = self.multi_exit(); config['endpoints'][1]['listenPort'] = 443; invalid.append(config)
        config = self.multi_exit(); config['target'] = '1.1.1.1'; invalid.append(config)
        config = self.multi_exit(); config['ports'] = [[443, 443], [8443, 8443]]; invalid.append(config)
        for config in invalid:
            with self.subTest(config=config), patch.object(relay.subprocess, 'run') as run:
                with self.assertRaises(ValueError):
                    relay.start(config)
                run.assert_not_called()
