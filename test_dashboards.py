"""Offline contracts for the generated dashboards and synthetic publication data."""
import ipaddress
import json
import unittest
from pathlib import Path

from scripts.build_dashboards import build, sample_rows, synthetic_frames

ROOT = Path(__file__).parent


def panels(items):
    return [p for item in items for p in [item, *panels(item.get('panels', []))]]


class DashboardTests(unittest.TestCase):
    def test_generated_artifacts_match_source(self):
        for demo, name in [(False, 'dashboard-flux.json'), (True, 'dashboard-demo.json')]:
            self.assertEqual(json.loads((ROOT/'grafana'/name).read_text(encoding='utf-8')), build(demo))

    def test_all_click_targets_exist_and_no_installation_uid_is_exported(self):
        for demo in (False, True):
            d = build(demo)
            self.assertIsNone(d['uid'])
            self.assertIsNone(d['id'])
            ps = panels(d['panels'])
            ids = [p['id'] for p in ps]
            self.assertEqual(len(ids), len(set(ids)))
            self.assertIn(55, ids)
            expected = '${DS_TESTDATA}' if demo else '${DS_INFLUXDB}'
            for p in ps:
                if p['type'] == 'row' or p['type'] == 'text':
                    continue
                self.assertEqual(p['datasource']['uid'], expected)
                for t in p['targets']:
                    self.assertEqual(t['datasource']['uid'], expected)

    def test_demo_is_testdata_only_and_uses_reserved_addresses(self):
        d = build(True)
        network = ipaddress.ip_network('192.0.2.0/24')
        for wan in ('wan1', 'wan2'):
            for row in sample_rows(wan):
                self.assertIn(ipaddress.ip_address(row['ip']), network)
                self.assertTrue(row['destination_display'].endswith('.example.invalid'))
            frames = synthetic_frames(wan)
            down = frames[0]['fields'][1]['values']
            up = frames[1]['fields'][1]['values']
            self.assertGreaterEqual(down[-1] + up[-1], sum(r['total_bps'] for r in sample_rows(wan)))
            self.assertEqual(frames[0]['fields'][0]['values'][-1], 1893489000000)
        for p in panels(d['panels']):
            for t in p.get('targets', []):
                self.assertEqual(t['scenarioId'], 'raw_frame')
                self.assertNotIn('query', t)
                self.assertIsInstance(json.loads(t['rawFrameContent']), list)

    def test_flux_snapshot_join_prevents_stale_detail_slots(self):
        d = build(False)
        p = next(p for p in panels(d['panels']) if p['id'] == 55)
        query = p['targets'][0]['query']
        self.assertIn('fortigate_consumer_detail', query)
        self.assertIn('${origem:doublequote}', query)
        self.assertIn('${wan:doublequote}', query)
        self.assertIn('on: ["_time"]', query)
        self.assertIn('range(start: start, stop: v.timeRangeStop)', query)
        self.assertNotIn(':json}', query)

    def test_demo_detail_fractions_match_each_origin(self):
        d = build(True)
        p = next(p for p in panels(d['panels']) if p['id'] == 55)
        fields = json.loads(p['targets'][0]['rawFrameContent'])[0]['fields']
        values = {f['name']: f['values'] for f in fields}
        for wan in ('wan1', 'wan2'):
            for source in sample_rows(wan):
                amount = sum(v for i, v in enumerate(values['total_bps'])
                             if values['ip'][i] == source['ip'] and values['wan'][i] == wan)
                self.assertAlmostEqual(amount, source['total_bps'])
        self.assertIn('rows=rows.filter(r=>r.ip===selected && r.wan===wan)', p['options']['getOption'])


if __name__ == '__main__':
    unittest.main()
