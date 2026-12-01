"""All flows, identities and fixtures are synthetic. Network access is forbidden."""
import json
import socket
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from collector import aggregate, connect, enrich, line_protocol, parse, snapshot, write
from enrichment import ASNLookup, FortiLogClient, HostnameLookup

FIXTURES = Path(__file__).parent / 'fixtures'
LINKS = {7: 'wan1', 8: 'wan2'}


def flow(serial='abc', up=100, down=200, src=12, dst=7,
         ip='192.0.2.10', destination='192.0.2.80', app='1001'):
    return (f'session info: proto=6\nstatistic(bytes/packets/allow_err): org={up}/1/0 reply={down}/2/0\n'
            f'dev={src}->{dst}/7->12\nserial={serial}\nuser=demo@example.invalid\n'
            f'hook=post dir=org act=snat {ip}:1234->{destination}:443\napp={app}\n')


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.network = patch.object(socket.socket, 'connect', side_effect=AssertionError('No network in tests'))
        self.network.start()
        self.addCleanup(self.network.stop)
        self.old = parse((FIXTURES / 'before.txt').read_text(), LINKS)
        self.new = parse((FIXTURES / 'after.txt').read_text(), LINKS)

    def test_parse_fixture_filters_inbound_and_incomplete(self):
        self.assertEqual(len(self.old), 3)
        self.assertEqual(len(self.new), 4)
        self.assertEqual({v[4] for v in self.new.values()}, {7, 8})

    def test_delta_uses_elapsed_bits(self):
        row = aggregate(self.old, self.new, 10)[7, '192.0.2.10']
        self.assertEqual((row['upload_bps'], row['download_bps']), (40, 80))
        self.assertEqual(row['matched_sessions'], 1)

    def test_reset_never_negative(self):
        row = aggregate(self.old, self.new, 10)[7, '192.0.2.12']
        self.assertEqual((row['upload_bps'], row['download_bps'], row['matched_sessions']), (0, 0, 0))

    def test_new_session_not_lifetime_rate(self):
        self.assertEqual(aggregate(self.old, self.new, 10)[8, '192.0.2.13']['download_bps'], 0)

    def test_disappeared_session(self):
        self.assertEqual(dict(aggregate(self.old, {}, 10)), {})

    def test_invalid_interval(self):
        for interval in (0, -1, float('nan'), float('inf')):
            with self.assertRaises(ValueError):
                aggregate({}, {}, interval)

    def test_flow_key_prevents_serial_reuse(self):
        old = parse(flow(), LINKS)
        new = parse(flow(destination='192.0.2.81', up=500), LINKS)
        self.assertEqual(aggregate(old, new, 10)[7, '192.0.2.10']['matched_sessions'], 0)

    def test_enrichment_measured_dominant_application(self):
        before = flow('aaa', app='1') + flow('bbb', app='2')
        after = flow('aaa', app='1', down=300) + flow('bbb', app='2', down=500)
        rows = aggregate(parse(before, LINKS), parse(after, LINKS), 10)
        enrich(rows, LINKS, {'2': 'Synthetic application'})
        self.assertEqual(rows[7, '192.0.2.10']['application'], 'Synthetic application')

    def test_unmapped_app_falls_back_to_id(self):
        rows = aggregate(self.old, self.new, 10)
        enrich(rows, LINKS, {})
        self.assertEqual(rows[7, '192.0.2.10']['application'], 'ID 1001')
        self.assertEqual(rows[7, '192.0.2.12']['destination_ip'], '-')

    def test_line_protocol_escapes_fields_and_heartbeats(self):
        rows = aggregate(self.old, self.new, 10)
        rows[7, '192.0.2.10']['users'] = {'demo"\\name@example.invalid\n'}
        text = line_protocol(rows, LINKS, 123, 10, 1)
        self.assertEqual(len(text.splitlines()), 6)
        self.assertIn('matched_sessions=1i', text)
        self.assertIn('wan=wan2', text)
        self.assertIn('demo\\"\\\\name@example.invalid ', text)

    def test_empty_success_heartbeat(self):
        self.assertEqual(len(line_protocol({}, LINKS, 0, 10, 0).splitlines()), 2)

    def test_unrecognized_snapshot_fails(self):
        with patch('collector.command', return_value='invalid response'):
            with self.assertRaises(RuntimeError):
                snapshot(Mock(), LINKS)

    def test_changed_session_layout_fails_before_success_metrics(self):
        changed = flow().replace('statistic(bytes/packets/allow_err):', 'changed-counter-layout:')
        with patch('collector.command', return_value=changed), patch('collector.line_protocol') as serialize:
            with self.assertRaisesRegex(RuntimeError, 'Session response not recognized'):
                sessions, _, duration = snapshot(Mock(), LINKS)
                serialize(aggregate({}, sessions, 10), LINKS, 0, 10, duration)
            serialize.assert_not_called()

    def test_documented_empty_snapshot_succeeds(self):
        for text in ('total session: 0\n', 'total session = 0\n'):
            with self.subTest(text=text), patch('collector.command', return_value=text):
                sessions, _, duration = snapshot(Mock(), LINKS)
                self.assertEqual(sessions, {})
                payload = line_protocol(aggregate({}, sessions, 10), LINKS, 0, 10, duration)
                self.assertEqual(payload.count('success=1i,hosts=0i'), 2)

    def test_valid_irrelevant_sessions_succeed_after_wan_filtering(self):
        for text in (flow(src=7, dst=12), flow(dst=9)):
            with self.subTest(text=text), patch('collector.command', return_value=text):
                sessions, _, duration = snapshot(Mock(), LINKS)
                self.assertEqual(sessions, {})
                payload = line_protocol(aggregate({}, sessions, 10), LINKS, 0, 10, duration)
                self.assertEqual(payload.count('success=1i,hosts=0i'), 2)

    def test_unreadable_markers_cannot_masquerade_as_empty(self):
        for text in ('session info: changed layout\ntotal session: 0\n', 'total session: 01\n'):
            with self.subTest(text=text), patch('collector.command', return_value=text):
                with self.assertRaises(RuntimeError):
                    snapshot(Mock(), LINKS)

    def test_malformed_hostname_boolean_fails_before_any_network(self):
        from collector import main
        for value in ('false', 'true', '', 0, 1, None, [], {}):
            config = {'interfaces': ['wan1'], 'enable_hostnames': value}
            with self.subTest(value=value), patch('sys.argv', ['collector.py', '--config-dir', 'config']), \
                    patch('collector.Path.read_text', return_value=json.dumps(config)), \
                    patch('collector.connect') as ssh, patch('collector.HostnameLookup') as hostnames, \
                    patch('collector.ASNLookup') as asn, patch('enrichment.http.client.HTTPSConnection') as https:
                with self.assertRaisesRegex(ValueError, 'enable_hostnames must be a JSON boolean'):
                    main()
                ssh.assert_not_called()
                hostnames.assert_not_called()
                asn.assert_not_called()
                https.assert_not_called()

    def test_literal_hostname_boolean_and_omission_keep_opt_in_semantics(self):
        from collector import main
        for setting, expected in (({}, False), ({'enable_hostnames': False}, False), ({'enable_hostnames': True}, True)):
            config = {'interfaces': ['wan1'], **setting}
            with self.subTest(setting=setting), patch('sys.argv', ['collector.py', '--config-dir', 'config']), \
                    patch('collector.Path.read_text', return_value=json.dumps(config)), \
                    patch('collector.connect', side_effect=RuntimeError('Stop before network')), \
                    patch('collector.HostnameLookup') as hostnames, patch('collector.ASNLookup'):
                with self.assertRaisesRegex(RuntimeError, 'Stop before network'):
                    main()
                self.assertEqual(hostnames.call_count, int(expected))

    def test_asn_enabled_boolean_rejects_truthy_strings_before_workers(self):
        with patch('enrichment.ThreadPoolExecutor') as workers:
            with self.assertRaisesRegex(ValueError, 'enabled must be a boolean'):
                ASNLookup(Path('unused-cache.json'), enabled='false')
            workers.assert_not_called()

    def test_ssh_unknown_host_rejected(self):
        import paramiko
        client = Mock()
        client.connect.side_effect = paramiko.SSHException('Unknown host')
        with patch('collector.paramiko.SSHClient', return_value=client), patch.dict('os.environ', {'OBSERVER_SSH_PASSWORD': 'synthetic'}):
            with self.assertRaises(paramiko.SSHException):
                connect({'host': 'firewall.example.invalid', 'username': 'demo@example.invalid', 'interfaces': ['wan1']}, Path('.'))
        self.assertIsInstance(client.set_missing_host_key_policy.call_args.args[0], paramiko.RejectPolicy)
        client.close.assert_called_once()

    def test_http_sink_refused(self):
        with self.assertRaises(ValueError):
            write({'url': 'http://metrics.example.invalid'}, '')

    def test_tls_default_context_and_mismatch_fail_before_request(self):
        connection = Mock()
        connection.sock.getpeercert.return_value = b'synthetic certificate'
        client = FortiLogClient({'host': 'firewall.example.invalid'}, '0' * 64)
        with patch('enrichment.http.client.HTTPSConnection', return_value=connection) as factory:
            with self.assertRaises(ssl.SSLError):
                client.request('/example')
        context = factory.call_args.kwargs['context']
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        connection.request.assert_not_called()
        connection.close.assert_called_once()

    def test_invalid_pin_fails_closed(self):
        with self.assertRaises(ValueError):
            FortiLogClient({'host': 'firewall.example.invalid'}, 'not-a-sha256')

    def test_hostname_exact_flow_and_allowed_event(self):
        client = FortiLogClient({'host': 'firewall.example.invalid'}, '')
        client.cookies = 'synthetic'
        key = next(iter(self.old))
        row = {'sessionid': int(key[0], 16), 'srcip': key[2], 'srcport': key[3], 'dstip': key[4],
               'dstport': key[5], 'proto': key[6], 'action': 'allow', 'hostname': 'observed.example.invalid'}
        wrong = dict(row, srcport='9999', hostname='wrong.example.invalid')
        blocked = dict(row, action='blocked', hostname='blocked.example.invalid')
        with patch.object(client, 'request', return_value=(200, json.dumps({'results': [wrong, blocked, row]}).encode())):
            self.assertEqual(client.hostname(key), 'observed.example.invalid')

    def test_asn_reserved_and_invalid_never_query(self):
        with tempfile.TemporaryDirectory(prefix='observer-test-', dir=Path(__file__).parent) as directory:
            lookup = ASNLookup(Path(directory) / 'cache.json', enabled=False)
            try:
                with patch.object(lookup, 'txt', side_effect=AssertionError('No DNS')):
                    self.assertEqual(lookup.get('192.0.2.10'), 'Rede privada/reservada')
                    self.assertEqual(lookup.get('bad'), 'IP inválido')
            finally:
                lookup.close()

    def test_hostname_budget_and_cache(self):
        lookup = HostnameLookup({'host': 'firewall.example.invalid'}, '')
        try:
            lookup.begin_batch()
            with patch.object(lookup.pool, 'submit') as submit:
                for i in range(20):
                    lookup.get((str(i),))
                self.assertEqual(submit.call_count, 6)
        finally:
            lookup.close()

    def test_sink_redirects_are_rejected(self):
        from collector import NoRedirect
        self.assertIsNone(NoRedirect().redirect_request(Mock(), None, 302, 'redirect', {}, 'http://other.example.invalid'))

    def test_sink_posts_token_with_verified_default_opener(self):
        response = Mock(status=204)
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        opener = Mock()
        opener.open.return_value = response
        with patch('collector.urllib.request.build_opener', return_value=opener), patch.dict('os.environ', {'OBSERVER_INFLUX_TOKEN': 'synthetic'}):
            write({'url': 'https://metrics.example.invalid', 'orgID': 'demo-org', 'bucketID': 'demo-bucket'}, 'synthetic payload')
        request = opener.open.call_args.args[0]
        self.assertEqual(request.method, 'POST')
        self.assertEqual(request.get_header('Authorization'), 'Token synthetic')
        self.assertEqual(request.data, b'synthetic payload')

    def test_asn_cache_success_and_failure_with_mock_dns(self):
        # Synthetic addresses remain reserved; only the address-classification seam is simulated.
        with tempfile.TemporaryDirectory(prefix='observer-test-', dir=Path(__file__).parent) as directory:
            lookup = ASNLookup(Path(directory) / 'cache.json', enabled=False)
            try:
                with patch('enrichment.ipaddress.ip_address', return_value=Mock(version=4, is_global=True)):
                    self.assertEqual(lookup.get('192.0.2.81'), '-')
                    with patch.object(lookup, 'txt', side_effect=['64500 | synthetic', '64500 | Synthetic network']):
                        lookup.lookup('192.0.2.81')
                    self.assertEqual(lookup.get('192.0.2.81'), 'AS64500 Synthetic network')
                    self.assertTrue((Path(directory) / 'cache.json').exists())
                    with patch.object(lookup, 'txt', side_effect=TimeoutError):
                        lookup.lookup('192.0.2.82')
                    self.assertEqual(lookup.get('192.0.2.82'), 'Indisponível')
            finally:
                lookup.close()

    def test_dashboard_is_parameterized(self):
        dashboard = json.loads((Path(__file__).parent / 'grafana' / 'dashboard.json').read_text(encoding='utf-8'))
        self.assertIsNone(dashboard['uid'])
        for panel in dashboard['panels']:
            self.assertEqual(panel['datasource']['uid'], '${DS_INFLUXDB}')


if __name__ == '__main__':
    unittest.main()
