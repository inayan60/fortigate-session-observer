"""Offline contracts for the generated dashboards and synthetic publication data."""
import ipaddress
import json
import shutil
import subprocess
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

    def test_access_titles_and_synthetic_identity_field(self):
        for demo in (False, True):
            by_id = {p['id']: p for p in panels(build(demo)['panels'])}
            self.assertEqual(by_id[54]['title'], 'Acessos por IP de origem')
            detail = by_id[55]
            self.assertTrue(detail['title'].startswith('Acessos por IP de origem · '))
            self.assertIn('r.observed_user', detail['options']['getOption'])
            self.assertNotIn('.user', detail['options']['getOption'])
            if demo:
                fields = json.loads(detail['targets'][0]['rawFrameContent'])[0]['fields']
                values = {f['name']: f['values'] for f in fields}
                self.assertNotIn('user', values)
                for evidence, user in zip(values['evidence'], values['observed_user']):
                    if evidence in ('FortiGate', 'Domínio em sessão'):
                        self.assertTrue(user.startswith('USUARIO.'))
                    else:
                        self.assertEqual(user, '-')

    def test_flux_trend_has_explicit_time_order(self):
        for p in build(False)['panels']:
            if p['id'] in (50, 51):
                for t in p['targets']:
                    if t['refId'] in ('A', 'B'):
                        self.assertIn('sort(columns: ["_time"])', t['query'])

    def test_demo_instructions_only_offer_available_selection(self):
        detail = next(p for p in panels(build(True)['panels']) if p['id'] == 55)
        self.assertNotIn('Também é possível selecionar o IP nas tabelas de detalhes.', detail['options']['getOption'])
        self.assertIn('selecione outra origem no ranking', detail['options']['getOption'])

    @unittest.skipUnless(shutil.which('node'), 'Node is required for the JavaScript runtime regression')
    def test_accesses_only_show_valid_observed_user_on_ungrouped_rows(self):
        code = (ROOT/'grafana/accesses.js').read_text(encoding='utf-8')
        script = '''const render=new Function('context', CODE);
const frames=[
 {ip:['192.0.2.10'],total_bps:[100],user:['legacy@example.invalid']},
 {ip:Array(6).fill('192.0.2.10'),total_bps:[100,90,80,70,60,50],slot:[1,2,3,4,5,6],
  evidence:['FortiGate','Agrupado','FortiGate','FortiGate','FortiGate','FortiGate'],
  user:Array(6).fill('legacy@example.invalid'),
  observed_user:['observed@example.invalid','grouped@example.invalid','-','N/A',' ',null]},
];
const labels=frames.map(frame=>render({
 panel:{chart:{getWidth:()=>900,getHeight:()=>500},data:{series:[{fields:
  Object.entries(frame).map(([name, values])=>({name, values}))}]}},
 grafana:{replaceVariables:key=>key.includes('origem')?'192.0.2.10':'wan1'},
}).graphic.filter(item=>item.type==='text').map(item=>item.style.text));
console.log(JSON.stringify(labels));'''.replace('CODE', json.dumps(code))
        result = subprocess.run(['node', '-e', script], capture_output=True, encoding='utf-8', check=True)
        legacy, current = json.loads(result.stdout)
        for labels in (legacy, current):
            self.assertIn('Acessos por IP de origem', labels)
            self.assertFalse(any('legacy@example.invalid' in label for label in labels))
        self.assertFalse(any('Usuário observado' in label for label in legacy))
        self.assertEqual([label for label in current if 'Usuário observado' in label],
                         ['Usuário observado · observed@example.invalid'])

    @unittest.skipUnless(shutil.which('node'), 'Node is required for the JavaScript runtime regression')
    def test_latest_value_is_chronological_even_for_shuffled_frames(self):
        code = (ROOT/'grafana/operator.js').read_text(encoding='utf-8')
        script = '''const fn=new Function('context', CODE);
const results=[];
for(const points of [[[3000,900],[1000,100],[2000,500]],[[2000,500],[3000,900],[1000,100]]]) {
 const context={panel:{chart:{getWidth:()=>600,getHeight:()=>650,off:()=>{},on:()=>{}},data:{series:[
 {refId:'A',fields:[{name:'Time',type:'time',values:points.map(p=>p[0])},
 {name:'Value',type:'number',values:points.map(p=>p[1])}]}]}},grafana:{theme:{isDark:true}}};
 const option=fn(context);results.push(option.series[0].data);
}
console.log(JSON.stringify(results));'''.replace('CODE', json.dumps(code))
        result = subprocess.run(['node', '-e', script], capture_output=True, text=True, check=True)
        for points in json.loads(result.stdout):
            self.assertEqual(points, [[1000, 100], [2000, 500], [3000, 900]])


if __name__ == '__main__':
    unittest.main()
