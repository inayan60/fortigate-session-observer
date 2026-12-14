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
         ip='192.0.2.10', destination='192.0.2.80', app='1001', user='demo@example.invalid'):
    identity = f'user={user}\n' if user else ''
    return (f'session info: proto=6\nstatistic(bytes/packets/allow_err): org={up}/1/0 reply={down}/2/0\n'
            f'dev={src}->{dst}/7->12\nserial={serial}\n{identity}'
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

    def test_detail_groups_preserve_directional_totals_and_separate_apps(self):
        links = {7: 'wan1'}
        before = flow('aaa', app='1') + flow('bbb', app='2') + flow('ccc', app='1')
        after = flow('aaa', up=150, down=500, app='1') + flow('bbb', up=200, down=400, app='2') + flow('ccc', up=120, down=300, app='1')
        rows = aggregate(parse(before, links), parse(after, links), 10)
        enrich(rows, links, {'1': 'Google.Maps', '2': 'Microsoft.Teams'})
        row = rows[7, '192.0.2.10']
        self.assertEqual(len(row['details']), 2)
        self.assertEqual({r['application_id'] for r in row['details']}, {'1', '2'})
        for field in ('download_bps', 'upload_bps'):
            self.assertAlmostEqual(sum(r[field] for r in row['details']), row[field])
        self.assertEqual(sum(r['sessions'] for r in row['details']), 3)
        payload = line_protocol(rows, links, 123, 10, 1)
        detail = [line for line in payload.splitlines() if line.startswith('fortigate_consumer_detail,')]
        self.assertEqual(len(detail), 2)
        self.assertTrue(all(line.endswith(' 123') for line in detail))
        self.assertTrue(all('application_id=' not in line.split(' ')[0] for line in detail))


    def test_detail_limit_keeps_exact_remainder_and_no_zero_groups(self):
        links = {7: 'wan1'}
        before = ''.join(flow(format(i + 1, 'x'), destination='203.0.113.' + str(i + 1)) for i in range(8))
        after = ''.join(flow(format(i + 1, 'x'), down=200 + i * 100, destination='203.0.113.' + str(i + 1)) for i in range(8))
        rows = aggregate(parse(before, links), parse(after, links), 10)
        enrich(rows, links, {})
        row = rows[7, '192.0.2.10']
        self.assertEqual(len(row['details']), 6)
        self.assertEqual(row['details'][-1]['service'], 'Outros destinos')
        self.assertEqual(row['details'][-1]['evidence'], 'Agrupado')
        self.assertTrue(all(detail['observed_user'] == 'demo@example.invalid' for detail in row['details'][:-1]))
        self.assertEqual(row['details'][-1].get('observed_user', '-'), '-')
        self.assertAlmostEqual(sum(r['download_bps'] for r in row['details']), row['download_bps'])
        self.assertEqual(sum(r['sessions'] for r in row['details']), 7)
        payload = line_protocol(rows, links, 123, 10, 1)
        last_slot = next(line for line in payload.splitlines() if ',slot=6 ' in line)
        self.assertIn(',observed_user="-"', last_slot)

    def test_detail_observed_user_requires_agreement_in_both_samples(self):
        alice, bob = 'alice@example.invalid', 'bob@example.invalid'
        for case, previous_user, current_user, expected in [
            ('stable', alice, alice, alice),
            ('mixed', bob, bob, '-'),
            ('missing before', '', alice, '-'),
            ('missing after', alice, '', '-'),
            ('placeholder', 'N/A', 'N/A', '-'),
            ('changed', bob, alice, '-'),
        ]:
            with self.subTest(case=case):
                common_user = 'N/A' if case == 'placeholder' else alice
                before = (flow('aaa', user=common_user) + flow('bbb', user=previous_user) +
                          flow('ccc', user=alice) + flow('ddd', down=300, user=alice) + flow('fff', user=common_user))
                after = (flow('aaa', down=500, user=common_user) + flow('bbb', down=400, user=current_user) +
                         flow('ccc', user=bob) + flow('ddd', user=bob) + flow('eee', down=900, user=bob) +
                         flow('fff', down=250, user=common_user))
                rows = aggregate(parse(before, LINKS), parse(after, LINKS), 10)
                enrich(rows, LINKS, {})
                detail, = rows[7, '192.0.2.10']['details']
                self.assertEqual(detail['sessions'], 3)
                self.assertEqual(detail.get('observed_user', '-'), expected)
                consumer, detail_line, *_ = line_protocol(rows, LINKS, 123, 10, 1).splitlines()
                aggregate_users = f'{common_user}, {bob}'
                self.assertIn(f',user="{aggregate_users}"', consumer)
                self.assertNotIn(',observed_user=', consumer)
                self.assertNotIn(',user=', detail_line)
                self.assertIn(f',observed_user="{expected}"', detail_line)


    def test_detail_never_identifies_a_service_from_generic_signature_or_asn(self):
        links = {7: 'wan1'}
        for app, names in [('0', {}), ('15895', {'15895': 'SSL'}), ('34039', {'34039': 'HTTP.BROWSER_Chrome'}), ('999', {})]:
            rows = aggregate(parse(flow(app=app), links), parse(flow(down=400, app=app), links), 10)
            enrich(rows, links, names)
            detail = rows[7, '192.0.2.10']['details'][0]
            self.assertEqual(detail['service'], 'Não identificado')
            self.assertEqual(detail['evidence'], 'Não identificado')


    def test_detail_domain_is_explicitly_session_evidence(self):
        class Lookup:
            def begin_batch(self):
                pass

            def get(self, key):
                self.key = key
                return 'observed.example' if key else '-'

        lookup = Lookup()
        links = {7: 'wan1'}
        rows = aggregate(parse(flow(app='0'), links), parse(flow(down=400, app='0'), links), 10)
        enrich(rows, links, {}, hostnames=lookup)
        detail = rows[7, '192.0.2.10']['details'][0]
        self.assertEqual(detail['service'], 'observed.example')
        self.assertEqual(detail['evidence'], 'Domínio em sessão')
        self.assertEqual(lookup.key[2:6], ('192.0.2.10', '1234', '192.0.2.80', '443'))


    def test_detail_resets_new_sessions_and_wans_do_not_mix(self):
        links = {7: 'wan1', 8: 'wan2'}
        before = flow('aaa', down=300) + flow('bbb', dst=8)
        after = flow('aaa', down=200) + flow('bbb', dst=8, down=400) + flow('ccc', down=900)
        rows = aggregate(parse(before, links), parse(after, links), 10)
        enrich(rows, links, {})
        self.assertEqual(rows[7, '192.0.2.10']['details'], [])
        self.assertEqual(len(rows[8, '192.0.2.10']['details']), 1)
        self.assertEqual(rows[8, '192.0.2.10']['details'][0]['download_bps'], 160)


    def test_detail_bound_is_per_wan_and_one_hostname_budget_per_batch(self):
        class Lookup:
            def __init__(self):
                self.batches = 0

            def begin_batch(self):
                self.batches += 1

            def get(self, key):
                return 'Indisponível'

        links = {7: 'wan1', 8: 'wan2'}
        before = ''.join(flow(format(i + 1, 'x'), dst=link, ip='192.0.2.' + str(i + 1))
                         for link in links for i in range(21))
        after = ''.join(flow(format(i + 1, 'x'), dst=link, ip='192.0.2.' + str(i + 1), down=300 + i)
                        for link in links for i in range(21))
        lookup = Lookup()
        rows = aggregate(parse(before, links), parse(after, links), 10)
        enrich(rows, links, {}, hostnames=lookup)
        self.assertEqual(lookup.batches, 1)
        for link in links:
            self.assertEqual(sum(bool(row['details']) for (idx, _), row in rows.items() if idx == link), 20)
            self.assertEqual(rows[link, '192.0.2.1']['details'], [])
        payload = line_protocol(rows, links, 123, 10, 1)
        lines = payload.splitlines()
        self.assertEqual(len({line.split(' ')[0] for line in lines}), len(lines))
        self.assertTrue(all(line.endswith(' 123') for line in lines))

    def test_primary_hostname_lookups_precede_details_across_wans(self):
        sessions = [
            (7, '192.0.2.10', '203.0.113.1', 700), (7, '192.0.2.10', '203.0.113.2', 600),
            (7, '192.0.2.10', '203.0.113.3', 500), (7, '192.0.2.10', '203.0.113.4', 400),
            (7, '192.0.2.10', '203.0.113.5', 300), (7, '192.0.2.11', '203.0.113.6', 800),
            (8, '192.0.2.12', '203.0.113.7', 900),
        ]
        before = ''.join(flow(str(i), dst=wan, ip=ip, destination=destination)
                         for i, (wan, ip, destination, _) in enumerate(sessions))
        after = ''.join(flow(str(i), dst=wan, ip=ip, destination=destination, down=down)
                        for i, (wan, ip, destination, down) in enumerate(sessions))
        rows = aggregate(parse(before, LINKS), parse(after, LINKS), 10)
        lookup = HostnameLookup({'host': 'firewall.example.invalid'}, '')
        self.addCleanup(lookup.close)
        with patch.object(lookup.pool, 'submit') as submit:
            enrich(rows, LINKS, {}, hostnames=lookup)
        destinations = [call.args[1][4] for call in submit.call_args_list]
        self.assertEqual(destinations, ['203.0.113.' + suffix for suffix in ('1', '6', '7', '2', '3', '4')])
        self.assertTrue(all(row['destination_hostname'] == 'Consultando...' for row in rows.values()))
        self.assertEqual(rows[7, '192.0.2.10']['details'][-1]['destination_hostname'], 'Não observado')


    def test_detail_ties_are_stable_and_shrinking_sample_has_no_old_slot(self):
        links = {7: 'wan1'}
        before = flow('aaa', destination='203.0.113.2') + flow('bbb', destination='203.0.113.1')
        after = flow('aaa', destination='203.0.113.2', down=300) + flow('bbb', destination='203.0.113.1', down=300)
        rows = aggregate(parse(before, links), parse(after, links), 3)
        enrich(rows, links, {})
        self.assertEqual([r['destination_ip'] for r in rows[7, '192.0.2.10']['details']], ['203.0.113.1', '203.0.113.2'])
        surviving = parse(flow('aaa', destination='203.0.113.2', down=400), links)
        smaller = aggregate(parse(after, links), surviving, 3)
        enrich(smaller, links, {})
        detail = [line for line in line_protocol(smaller, links, 456, 3, 1).splitlines()
                  if line.startswith('fortigate_consumer_detail,')]
        self.assertEqual(len(detail), 1)
        self.assertIn(',slot=1 ', detail[0])
        self.assertTrue(detail[0].endswith(' 456'))
        row = smaller[7, '192.0.2.10']
        self.assertAlmostEqual(round(row['download_bps'], 6),
                               sum(round(r['download_bps'], 6) for r in row['details']), places=5)


    def test_dashboard_is_parameterized(self):
        dashboard = json.loads((Path(__file__).parent / 'grafana' / 'dashboard.json').read_text(encoding='utf-8'))
        self.assertIsNone(dashboard['uid'])
        for panel in dashboard['panels']:
            self.assertEqual(panel['datasource']['uid'], '${DS_INFLUXDB}')


if __name__ == '__main__':
    unittest.main()
