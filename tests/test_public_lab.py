import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lab import manage


class PublicLabConfig(unittest.TestCase):
    def render(self, domain=None):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        state = Path(directory.name)
        with patch.object(manage, 'STATE', state):
            manage.generate_compose({'forcad_password': 'test-only-password'}, domain)
        return state, json.loads((state / 'compose.json').read_text())

    def test_public_mode_exposes_only_gateway_to_existing_edge(self):
        state, config = self.render('vakuum.cc')
        self.assertTrue(config['networks']['default']['internal'])
        self.assertEqual(config['networks']['edge'], {'external': True, 'name': 'vakuum-space_edge'})
        services = config['services']
        self.assertTrue(all(not service.get('ports') for service in services.values()))
        self.assertEqual(services['nginx']['networks']['edge']['aliases'], ['adkit-lab-gateway'])
        self.assertIn('--secure-cookies', services['panel']['command'])
        owner = '%d:%d' % (os.getuid(), os.getgid())
        for name in ('panel', 'agent', 'initializer', 'team-alpha', 'team-bravo', 'team-charlie'):
            self.assertEqual(services[name]['user'], owner)
        for name, service in services.items():
            if name != 'nginx':
                self.assertNotIn('edge', service.get('networks', []))
        metadata = json.loads((state / 'public.json').read_text())
        self.assertEqual(len(metadata['services']), 9)
        nginx = (state / 'nginx.conf').read_text()
        caddy = (state / 'lab.caddy').read_text()
        self.assertEqual(caddy.count('reverse_proxy adkit-lab-gateway:'), 11)
        for index, team in enumerate(manage.TEAMS):
            for name, port in manage.PORTS.items():
                self.assertIn('team-%s:%d' % (team, port), nginx)
                self.assertIn('%s-%s.vakuum.cc' % (team, name), caddy)
                self.assertIn('adkit-lab-gateway:%d' % (port + index * 1000), caddy)

    def test_local_mode_preserves_loopback_ports(self):
        state, config = self.render()
        self.assertTrue(all(port.startswith('127.0.0.1:') for port in config['services']['nginx']['ports']))
        self.assertFalse((state / 'public.json').exists())
        self.assertNotIn('external', config['networks']['edge'])

    def test_invalid_domain_rejected(self):
        for value in ('*.vakuum.cc', 'vakuum.cc\nexample.com', 'https://vakuum.cc', '-bad.cc', 'bad..cc'):
            with self.assertRaises(ValueError):
                manage.domain_name(value)


if __name__ == '__main__':
    unittest.main()
