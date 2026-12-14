"""Build portable Flux and synthetic TestData dashboards; never contact a server."""
import copy
import json
import math
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INFLUX = {'type': 'influxdb', 'uid': '${DS_INFLUXDB}'}
TESTDATA = {'type': 'grafana-testdata-datasource', 'uid': '${DS_TESTDATA}'}
BASE = {
    'id': None, 'uid': None, 'title': 'Session Observer · consumo por usuário',
    'schemaVersion': 41, 'version': 1, 'editable': True, 'timezone': 'utc',
    'time': {'from': 'now-30m', 'to': 'now'}, 'refresh': '15s',
    'annotations': {'list': []}, 'links': [], 'tags': ['session-observer'],
    'templating': {'list': [
        {'name': 'origem', 'type': 'textbox', 'query': '-', 'hide': 2,
         'current': {'text': '-', 'value': '-'}, 'skipUrlSync': False},
        {'name': 'wan', 'type': 'custom', 'query': 'wan1,wan2', 'hide': 2,
         'current': {'text': 'wan1', 'value': 'wan1'}, 'multi': False,
         'includeAll': False, 'skipUrlSync': False},
        {'name': 'bucket', 'type': 'constant', 'query': 'fortigate_consumers', 'hide': 2,
         'current': {'text': 'fortigate_consumers', 'value': 'fortigate_consumers'}}
    ]}
}


def frame(ref, columns):
    """Grafana DataFrameDTO accepted by TestData's raw_frame scenario."""
    return {'refId': ref, 'fields': [
        {'name': name, 'type': kind, 'values': values}
        for name, kind, values in columns]}


def sample_rows(wan):
    users = ['USUARIO.A', 'USUARIO.B', 'USUARIO.C', 'USUARIO.D', 'USUARIO.E']
    totals = [12600000, 7400000, 3200000, 1600000, 540000] if wan == 'wan1' else [4200000, 1600000, 720000, 180000, 60000]
    offset = 10 if wan == 'wan1' else 20
    return [{'ip': f'192.0.2.{offset+i}', 'user': user, 'total_bps': total,
             'download_bps': total * .83, 'upload_bps': total * .17,
             'sessions': 12 + i * 7, 'application': ['Video.Demo', 'Collaboration.Demo', 'Cloud.Demo', 'Não identificada', 'Web.Demo'][i],
             'destination_display': f'service-{i+1}.example.invalid',
             'destination_asn': 'AS64496 · Rede de documentação'}
            for i, (user, total) in enumerate(zip(users, totals))]


def rows_frame(ref, rows):
    return frame(ref, [(key, 'number' if isinstance(rows[0][key], (int, float)) else 'string',
                        [row[key] for row in rows]) for key in rows[0]])


def synthetic_frames(wan):
    # Fixed fictional timeline: the screenshots never borrow real traffic shapes.
    end = int(datetime(2030, 1, 1, 9, 10, tzinfo=timezone.utc).timestamp()*1000)
    times = [end - (59-i)*30000 for i in range(60)]
    scale = 1 if wan == 'wan1' else .38
    down = [round(scale * (40000000 + 7000000*math.sin(i/5) + 2400000*math.cos(i/2))) for i in range(60)]
    up = [round(scale * (8000000 + 1100000*math.sin(i/4+.8))) for i in range(60)]
    return [frame('A', [('Time', 'time', times), ('Bits received', 'number', down)]),
            frame('B', [('Time', 'time', times), ('Bits sent', 'number', up)]),
            rows_frame('C', sample_rows(wan)), frame('D', [('Value', 'number', [12])])]


def query(text, ref, ds):
    return {'refId': ref, 'datasource': ds, 'query': text, 'resultFormat': 'table'}


def snapshot_query(wan, measurement='fortigate_consumer', selected=False):
    wan_expr = '${wan:doublequote}' if selected else json.dumps(wan)
    source_filter = ' and r.ip == ${origem:doublequote}' if selected else ''
    return '''import "date"
start = date.sub(d: 2m, from: v.timeRangeStop)
snapshot = from(bucket: ${bucket:doublequote})
  |> range(start: start, stop: v.timeRangeStop)
  |> filter(fn: (r) => r._measurement == "fortigate_collector" and r.wan == WAN and r._field == "success")
  |> group() |> last() |> keep(columns: ["_time"])
rows = from(bucket: ${bucket:doublequote})
  |> range(start: start, stop: v.timeRangeStop)
  |> filter(fn: (r) => r._measurement == "MEASUREMENT" and r.wan == WANSOURCE)
  |> pivot(rowKey: ["_time"], columnKey: ["_field"], valueColumn: "_value")
  |> group()
join(tables: {rows: rows, snapshot: snapshot}, on: ["_time"], method: "inner")
  |> sort(columns: ["total_bps"], desc: true) |> limit(n: 20)
  |> map(fn: (r) => ({r with destination_display: if exists r.destination_hostname and r.destination_hostname != "-" and r.destination_hostname != "Não observado" and r.destination_hostname != "Consultando..." and r.destination_hostname != "Indisponível" then r.destination_hostname else if exists r.destination_ip then r.destination_ip else "-"}))
'''.replace('WANSOURCE', wan_expr + source_filter).replace('WAN', wan_expr).replace('MEASUREMENT', measurement)


def chart_options(code):
    return {'renderer': 'svg', 'editorMode': 'code', 'editor': {'format': 'auto'},
            'map': 'none', 'themeEditor': {'name': 'default', 'config': '{}'},
            'getOption': code, 'visualEditor': {'code': 'return {};', 'dataset': [], 'series': []}}


def target_frames(frames):
    return [{'refId': f['refId'], 'datasource': TESTDATA, 'scenarioId': 'raw_frame',
             'rawFrameContent': json.dumps([f], ensure_ascii=False)} for f in frames]


def table_config():
    labels = [('ip', 'IP de origem', 135), ('user', 'Usuário', 170), ('total_bps', 'Total', 200),
              ('download_bps', 'Download', 110), ('upload_bps', 'Upload', 110),
              ('sessions', 'Sessões', 95), ('application', 'Aplicação', 190),
              ('destination_display', 'Destino observado', 330), ('destination_asn', 'Rede / ASN', 360)]
    overrides = []
    for name, label, width in labels:
        props = [{'id': 'displayName', 'value': label}, {'id': 'custom.width', 'value': width}]
        if name.endswith('_bps'):
            props += [{'id': 'unit', 'value': 'bps'}, {'id': 'decimals', 'value': 1}]
        if name == 'total_bps':
            props += [{'id': 'custom.cellOptions', 'value': {'mode': 'basic', 'type': 'gauge'}},
                      {'id': 'color', 'value': {'fixedColor': '#73B5FF', 'mode': 'fixed'}}, {'id': 'min', 'value': 0}]
        overrides.append({'matcher': {'id': 'byName', 'options': name}, 'properties': props})
    return {'defaults': {'color': {'fixedColor': '#1a1818', 'mode': 'shades'}, 'noValue': 'Sem dados',
                         'custom': {'align': 'left', 'filterable': False, 'cellOptions': {'type': 'color-background'}}},
            'overrides': overrides}


def build(demo=False):
    d = copy.deepcopy(BASE)
    ds = TESTDATA if demo else INFLUX
    d['__inputs'] = [{'name': 'DS_TESTDATA' if demo else 'DS_INFLUXDB',
                     'label': 'TestData' if demo else 'InfluxDB (Flux)', 'type': 'datasource',
                     'pluginId': ds['type'], 'pluginName': 'TestData' if demo else 'InfluxDB'}]
    if demo:
        d.update(title='Session Observer · DEMO · dados fictícios', refresh='',
                 time={'from': '2030-01-01T08:40:00Z', 'to': '2030-01-01T09:10:00Z'})
    operator = (ROOT/'grafana/operator.js').read_text(encoding='utf-8')
    panels = []
    for i, wan in enumerate(('wan1', 'wan2')):
        code = operator.replace('__OPERATOR__', 'LINK A' if i == 0 else 'LINK B').replace('__WAN__', wan)
        # Public edition has no authoritative Zabbix interface datasource. A/B are sampled sums.
        code = code.replace('Última leitura acima · tendência no período', 'Estimativa por sessões · não é o total do link')
        if demo:
            targets = target_frames(synthetic_frames(wan))
        else:
            targets = [query(snapshot_query(wan), 'C', ds)]
            for ref, field in [('A', 'download_bps'), ('B', 'upload_bps')]:
                flux = '''from(bucket: ${bucket:doublequote}) |> range(start: v.timeRangeStart, stop: v.timeRangeStop)
  |> filter(fn: (r) => r._measurement == "fortigate_consumer" and r.wan == "WAN" and r._field == "FIELD")
  |> group(columns: ["_time"]) |> sum() |> group() |> keep(columns: ["_time", "_value"])
  |> sort(columns: ["_time"])
'''.replace('WAN', wan).replace('FIELD', field)
                targets.append(query(flux, ref, ds))
            age = '''from(bucket: ${bucket:doublequote}) |> range(start: -15m)
  |> filter(fn: (r) => r._measurement == "fortigate_collector" and r.wan == "WAN" and r._field == "success")
  |> last() |> map(fn: (r) => ({_time: r._time, _value: float(v: uint(v: now()) - uint(v: r._time)) / 1000000000.0}))
  |> keep(columns: ["_time", "_value"])'''.replace('WAN', wan)
            targets.append(query(age, 'D', ds))
        panels.append({'id': 50+i, 'title': '', 'type': 'volkovlabs-echarts-panel', 'transparent': True,
                       'gridPos': {'x': i*12, 'y': 0, 'w': 12, 'h': 17}, 'datasource': ds,
                       'targets': targets, 'fieldConfig': {'defaults': {}, 'overrides': []}, 'options': chart_options(code)})
    for i, wan in enumerate(('wan1', 'wan2')):
        targets = target_frames([rows_frame('A', sample_rows(wan))]) if demo else [query(snapshot_query(wan), 'A', ds)]
        panels.append({'id': 37+i, 'type': 'table', 'title': ('LINK A' if i == 0 else 'LINK B')+' · consumidores e destinos'+(' · DEMO fictícia' if demo else ''),
                       'transparent': True, 'gridPos': {'x': 0, 'y': 17+i*10, 'w': 24, 'h': 10},
                       'datasource': ds, 'targets': targets, 'fieldConfig': table_config(),
                       'options': {'cellHeight': 'md', 'showHeader': True, 'sortBy': [{'displayName': 'Total', 'desc': True}]},
                       'transformations': [{'id': 'filterFieldsByName', 'options': {'include': {'names': ['ip', 'user', 'total_bps', 'download_bps', 'upload_bps', 'sessions', 'application', 'destination_display', 'destination_asn']}}}]})
        if not demo:
            p = panels[-1]
            for override in p['fieldConfig']['overrides']:
                if override['matcher']['options'] == 'ip':
                    override['properties'].append({'id': 'links', 'value': [{'title': 'Ver acessos', 'targetBlank': False,
                        'url': '?${__url_time_range}&var-origem=${__data.fields.ip}&var-wan='+wan+'&viewPanel=panel-55'}]})
    detail_code = (ROOT/'grafana/accesses.js').read_text(encoding='utf-8')
    if demo:
        detail_rows = [dict(ip=rs['ip'], wan=link, slot=str(i+1), service=service, evidence=evidence,
                            destination_ip=f'198.51.100.{80+i}' if i < 4 else '-',
                            observed_user=rs['user'] if i < 3 else '-', total_bps=rs['total_bps']*fraction,
                            _time=int(datetime(2030, 1, 1, 9, 10, tzinfo=timezone.utc).timestamp()*1000))
                       for link in ('wan1', 'wan2') for rs in sample_rows(link)
                       for i, (service, evidence, fraction) in enumerate([
                           ('Video.Demo', 'FortiGate', .61), ('Collaboration.Demo', 'FortiGate', .19),
                           ('files.example.invalid', 'Domínio em sessão', .10),
                           ('Não identificado', 'Não identificado', .06), ('Outros destinos', 'Agrupado', .04)])]
        detail_targets = target_frames([rows_frame('A', detail_rows)])
        detail_code = detail_code.replace('rows.sort(', 'rows=rows.filter(r=>r.ip===selected && r.wan===wan);\nrows.sort(')
        detail_code = detail_code.replace('Também é possível selecionar o IP nas tabelas de detalhes.',
                                          'Na demo, volte ao dashboard e selecione outra origem no ranking.')
    else:
        detail_targets = [query(snapshot_query('wan1', 'fortigate_consumer_detail', selected=True), 'A', ds)]
    detail_panel = {'id': 55, 'title': 'Acessos por IP de origem · '+('DEMO fictícia' if demo else 'selecione no ranking'),
                    'type': 'volkovlabs-echarts-panel', 'transparent': True,
                    'gridPos': {'x': 0, 'y': 38, 'w': 24, 'h': 12}, 'datasource': ds,
                    'targets': detail_targets, 'fieldConfig': {'defaults': {}, 'overrides': []}, 'options': chart_options(detail_code)}
    panels.append({'id': 54, 'type': 'row', 'title': 'Acessos por IP de origem', 'collapsed': True,
                   'gridPos': {'x': 0, 'y': 37, 'w': 24, 'h': 1}, 'panels': [detail_panel]})
    if demo:
        for panel in panels:
            panel['gridPos']['y'] += 2
            for child in panel.get('panels', []):
                child['gridPos']['y'] += 2
        panels.insert(0, {'id': 60, 'type': 'text', 'title': '', 'transparent': True,
                          'gridPos': {'x': 0, 'y': 0, 'w': 24, 'h': 2},
                          'options': {'mode': 'markdown', 'content': '**SESSION OBSERVER · DEMONSTRAÇÃO COM DADOS FICTÍCIOS** — usuários, IPs, domínios e tráfego sintéticos. Sem conexão com ambientes reais.'}})
    d['panels'] = panels
    return d


def main():
    for demo, name in [(False, 'dashboard-flux.json'), (True, 'dashboard-demo.json')]:
        # One JSON object per line keeps generated files under the repository line limit.
        dashboard = build(demo)
        text = '{\n'+',\n'.join(' '+json.dumps(key)+': '+json.dumps(value, ensure_ascii=False)
                                for key, value in dashboard.items())+'\n}\n'
        (ROOT/'grafana'/name).write_text(text, encoding='utf-8')
        print(name)


if __name__ == '__main__':
    main()
