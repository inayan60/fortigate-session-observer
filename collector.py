"""Collect estimated outbound IPv4 rates from FortiGate SSH session deltas.

IPv4 session counters are estimates, not authoritative interface totals.
Only aggregated source/WAN samples are persisted, never the raw session dump.
"""
import argparse
import json
import logging
import math
import os
import re
import time
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path

import paramiko
from enrichment import ASNLookup, HostnameLookup

LOG = logging.getLogger('session-observer')
PROMPT = re.compile(r'(?:^|\n)[^\n\r]{1,150} [#$]\s*$')
ERROR = re.compile(r'Command fail|command parse error|Permission denied|Unknown action', re.I)
UNKNOWN_USERS = {'', '-', '--', 'n/a', 'unknown', 'none', 'null', '(null)', 'undefined'}


def read_prompt(channel, timeout=45):
    data = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if channel.recv_ready():
            chunk = channel.recv(65536)
            if not chunk:
                raise ConnectionError('SSH closed')
            data.extend(chunk)
            if len(data) > 64 * 1024 * 1024:
                raise RuntimeError('Session dump exceeded safety limit')
            for marker in (b'--More--', b'-- More --'):
                if marker in data[-4096:]:
                    channel.sendall(' ')
                    idx = data.rfind(marker)
                    del data[idx:idx + len(marker)]
            tail = data[-4096:].decode(errors='replace').replace('\r', '')
            if PROMPT.search(tail):
                return data.decode(errors='replace').replace('\r', '')
        elif channel.closed:
            raise ConnectionError('SSH channel closed')
        else:
            time.sleep(0.025)
    raise TimeoutError('FortiGate prompt timeout')


def command(channel, text):
    channel.sendall(text + '\n')
    output = read_prompt(channel)
    if ERROR.search(output):
        raise RuntimeError('Read-only diagnostic command rejected')
    return output


def parse(output, links):
    result = {}
    structural_records = 0
    for block in output.split('session info:')[1:]:
        serial = re.search(r'\bserial=([0-9a-f]+)', block)
        counters = re.search(r'statistic\(bytes/packets/allow_err\):\s*org=(\d+)/\d+/\d+\s+reply=(\d+)', block)
        dev = re.search(r'\bdev=(\d+)->(\d+)/', block)
        flow = re.search(r'hook=\w+ dir=org act=\w+\s+(\d+\.\d+\.\d+\.\d+):(\d+)->(\d+\.\d+\.\d+\.\d+):(\d+)', block)
        if not all((serial, counters, dev, flow)):
            continue
        structural_records += 1
        link = int(dev[2])
        if link not in links or int(dev[1]) in links:
            continue
        user = re.search(r'\buser=(\S+)', block)
        proto = re.search(r'\bproto=(\d+)', block)
        key = (serial[1], link, *flow.groups(), proto[1] if proto else '')
        app = re.search(r'\bapp=(\d+)', block)
        result[key] = (int(counters[1]), int(counters[2]), user[1] if user else '', flow[1], link, flow[3], app[1] if app else '0')
    # Count structure before WAN filtering: irrelevant sessions are still readable.
    # An explicit zero-session summary is valid only without session markers.
    documented_empty = 'session info:' not in output and re.search(r'^\s*total session\s*[:=]\s*0\s*$', output, re.M)
    if structural_records == 0 and not documented_empty:
        raise RuntimeError('Session response not recognized')
    return result


def aggregate(old, new, elapsed):
    if not math.isfinite(elapsed) or elapsed <= 0:
        raise ValueError('Sample interval must be positive')
    rows = defaultdict(lambda: {'upload_bps': 0.0, 'download_bps': 0.0, 'sessions': 0, 'matched_sessions': 0, 'users': set(),
                              'destinations': defaultdict(float), 'apps': defaultdict(float), 'dominant_sessions': {},
                              'groups': defaultdict(lambda: {'download_bps': 0.0, 'upload_bps': 0.0, 'sessions': 0})})
    for key, (up, down, user, ip, link, dst, app) in new.items():
        row = rows[link, ip]
        row['sessions'] += 1
        if user:
            row['users'].add(user)
        previous = old.get(key)
        if previous is None or up < previous[0] or down < previous[1]:
            continue
        row['matched_sessions'] += 1
        upload = (up - previous[0]) * 8 / elapsed
        download = (down - previous[1]) * 8 / elapsed
        row['upload_bps'] += upload
        row['download_bps'] += download
        traffic = upload + download
        if traffic > 0:
            group = row['groups'][dst, app]
            observed_user = user if user == previous[2] and user.casefold() not in UNKNOWN_USERS else '-'
            if group['sessions'] == 0:
                group['observed_user'] = observed_user
            elif group['observed_user'] != observed_user:
                group['observed_user'] = '-'
            group['download_bps'] += download
            group['upload_bps'] += upload
            group['sessions'] += 1
        row['destinations'][dst] += traffic
        row['apps'][dst, app] += traffic
        previous_best = row['dominant_sessions'].get((dst, app))
        if traffic > 0 and (previous_best is None or traffic > previous_best[0]):
            row['dominant_sessions'][dst, app] = (traffic, key)
    return rows


def enrich(rows, links, apps, asn_lookup=None, hostnames=None):
    if hostnames is not None:
        hostnames.begin_batch()
    for row in rows.values():
        dst = max(row['destinations'], key=row['destinations'].get, default='-')
        if dst != '-' and row['destinations'][dst] <= 0:
            dst = '-'
        candidates = {app: amount for (destination, app), amount in row['apps'].items() if destination == dst}
        app = max(candidates, key=candidates.get, default='0')
        row.update(destination_ip=dst, application_id=app,
                   application=apps.get(app, 'ID ' + app) if app != '0' else 'Não identificada',
                   destination_asn='-', destination_hostname='-', details=[])
    top_rows = []
    for link in links:
        ordered = sorted((row for (idx, _), row in rows.items() if idx == link),
                         key=lambda row: row['download_bps'] + row['upload_bps'], reverse=True)
        for row in ordered[:20]:
            if asn_lookup is not None:
                row['destination_asn'] = asn_lookup.get(row['destination_ip'])
            if hostnames is not None:
                selected = row['dominant_sessions'].get((row['destination_ip'], row['application_id']))
                row['destination_hostname'] = hostnames.get(selected[1] if selected else None)
            top_rows.append(row)
    # Give every WAN's primary destinations first use of the shared hostname budget.
    for row in top_rows:
        row['details'] = detail_groups(row, apps, hostnames)


def detail_groups(row, apps, hostnames=None):
    """Top five measured destination/application groups, plus an exact remainder."""
    ordered = sorted(row['groups'].items(), key=lambda item: (-(item[1]['download_bps'] + item[1]['upload_bps']), item[0]))
    result = []
    unavailable = {'-', 'Não observado', 'Indisponível', 'Consultando...'}
    for (dst, app), amounts in ordered[:5]:
        name = apps.get(app, 'ID ' + app) if app != '0' else 'Não identificada'
        generic = name in {'SSL', 'HTTP', 'HTTPS', 'QUIC', 'DNS'} or name.startswith(('SSL_', 'HTTP.BROWSER_'))
        selected = row['dominant_sessions'].get((dst, app))
        hostname = hostnames.get(selected[1] if selected else None) if hostnames else '-'
        known_app = app != '0' and app in apps and not generic
        evidence = 'FortiGate' if known_app else ('Domínio em sessão' if hostname not in unavailable else 'Não identificado')
        display = name if known_app else (hostname if hostname not in unavailable else 'Não identificado')
        result.append(dict(amounts, destination_ip=dst, application_id=app, application=name,
                           destination_hostname=hostname, service=display, evidence=evidence))
    if len(ordered) > 5:
        remainder = [value for _, value in ordered[5:]]
        result.append({'destination_ip': '-', 'application_id': '-', 'application': '-',
                       'destination_hostname': '-', 'service': 'Outros destinos', 'evidence': 'Agrupado', 'observed_user': '-',
                       **{field: sum(value[field] for value in remainder)
                          for field in ('download_bps', 'upload_bps', 'sessions')}})
    return result



def tag(value):
    return str(value).replace('\\', '\\\\').replace(' ', '\\ ').replace(',', '\\,').replace('=', '\\=')


def string(value):
    return '"' + str(value).replace('\\', '\\\\').replace('"', '\\"').replace('\n', ' ').replace('\r', ' ') + '"'


def line_protocol(rows, links, timestamp_ns, elapsed, dump_seconds):
    lines = []
    for (link, ip), row in rows.items():
        fields = 'download_bps={:.6f},upload_bps={:.6f},total_bps={:.6f},sessions={}i,matched_sessions={}i,user={}'.format(
            row['download_bps'], row['upload_bps'], row['download_bps'] + row['upload_bps'], row['sessions'], row['matched_sessions'], string(', '.join(sorted(row['users'])) or '-'))
        for name in ('destination_ip', 'destination_asn', 'application_id', 'application', 'destination_hostname'):
            fields += ',' + name + '=' + string(row.get(name, '-'))
        lines.append('fortigate_consumer,device=observer,wan={},ip={} {} {}'.format(tag(links[link]), tag(ip), fields, timestamp_ns))
        for slot, detail in enumerate(row.get('details', []), 1):
            detail_fields = 'download_bps={:.6f},upload_bps={:.6f},total_bps={:.6f},sessions={}i,observed_user={}'.format(
                detail['download_bps'], detail['upload_bps'], detail['download_bps'] + detail['upload_bps'],
                detail['sessions'], string(detail.get('observed_user', '-')))
            for name in ('destination_ip', 'application_id', 'application', 'destination_hostname', 'service', 'evidence'):
                detail_fields += ',' + name + '=' + string(detail[name])
            lines.append('fortigate_consumer_detail,device=observer,wan={},ip={},slot={} {} {}'.format(
                tag(links[link]), tag(ip), slot, detail_fields, timestamp_ns))
    for link, name in links.items():
        these = [r for (idx, _), r in rows.items() if idx == link]
        fields = 'success=1i,hosts={}i,sessions={}i,matched_sessions={}i,interval_seconds={:.6f},dump_seconds={:.6f}'.format(
            len(these), sum(r['sessions'] for r in these), sum(r['matched_sessions'] for r in these), elapsed, dump_seconds)
        lines.append('fortigate_collector,device=observer,wan={} {} {}'.format(tag(name), fields, timestamp_ns))
    return '\n'.join(lines) + '\n'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never forward an InfluxDB writer token to a redirected endpoint."""
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


def write(influx, payload):
    if urllib.parse.urlsplit(influx['url']).scheme != 'https':
        raise ValueError('InfluxDB requires HTTPS with a trusted certificate')
    query = urllib.parse.urlencode({'org': influx['orgID'], 'bucket': influx['bucketID'], 'precision': 'ns'})
    request = urllib.request.Request(influx['url'] + '/api/v2/write?' + query, data=payload.encode(), headers={
        'Authorization': 'Token ' + os.environ['OBSERVER_INFLUX_TOKEN'], 'Content-Type': 'text/plain; charset=utf-8'}, method='POST')
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=15) as response:
        if response.status != 204:
            raise RuntimeError('Unexpected InfluxDB write status')


def connect(config, directory):
    client = paramiko.SSHClient()
    client.load_host_keys(str(directory / 'known_hosts'))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        client.connect(config['host'], username=config['username'], password=os.environ['OBSERVER_SSH_PASSWORD'], look_for_keys=False, allow_agent=False, timeout=15, auth_timeout=20)
        client.get_transport().set_keepalive(15)
        channel = client.invoke_shell(width=240, height=1000)
        read_prompt(channel)
        links = {}
        for wan in config['interfaces']:
            if not re.fullmatch(r'[A-Za-z0-9_.-]{1,32}', wan):
                raise ValueError('Invalid interface name')
            output = command(channel, 'diagnose netlink interface list ' + wan)
            match = re.search(r'if=' + wan + r'\b[^\n]*\bindex=(\d+)', output)
            if not match:
                raise RuntimeError('WAN kernel index not found')
            links[int(match[1])] = wan
        command(channel, 'diagnose sys session filter clear')
        return client, channel, links
    except Exception:
        client.close()
        raise


def snapshot(channel, links):
    start = time.monotonic()
    raw = command(channel, 'diagnose sys session list')
    end = time.monotonic()
    return parse(raw, links), (start + end) / 2, end - start


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config-dir', type=Path)
    parser.add_argument('--state-dir', type=Path, default=Path('state'))
    parser.add_argument('--interval', type=float, default=15)
    parser.add_argument('--enable-asn', action='store_true', help='Opt in to external DNS enrichment')
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--demo', action='store_true', help='Synthetic offline example; no connections or writes')
    args = parser.parse_args()
    if args.demo:
        fixtures = Path(__file__).parent / 'fixtures'
        links = {7: 'wan1', 8: 'wan2'}
        old = parse((fixtures / 'before.txt').read_text(), links)
        new = parse((fixtures / 'after.txt').read_text(), links)
        rows = aggregate(old, new, 10)
        enrich(rows, links, {})
        print(line_protocol(rows, links, 0, 10, 0), end='')
        return
    if args.config_dir is None or not math.isfinite(args.interval) or args.interval < 10:
        parser.error('Live collection requires --config-dir and interval >= 10 seconds')
    directory = args.config_dir
    firewall = json.loads((directory / 'firewall.json').read_text())
    enable_hostnames = firewall.get('enable_hostnames', False)
    if type(enable_hostnames) is not bool:
        raise ValueError('enable_hostnames must be a JSON boolean')
    if not firewall.get('interfaces') or not isinstance(firewall['interfaces'], list):
        raise ValueError('Explicit nonempty interfaces list required')
    influx = json.loads((directory / 'influx.json').read_text())
    app_path = directory / 'applications.json'
    apps = json.loads(app_path.read_text()) if app_path.exists() else {}
    if not isinstance(apps, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in apps.items()):
        raise ValueError('Application map must contain string IDs and names')
    asn_lookup = ASNLookup(args.state_dir / 'asn-cache.json', enabled=args.enable_asn)
    hostnames = HostnameLookup(firewall, firewall.get('https_sha256', '')) if enable_hostnames else None
    client = None
    try:
        client, channel, links = connect(firewall, directory)
        old, then, _ = snapshot(channel, links)
        while True:
            time.sleep(args.interval)
            new, now, duration = snapshot(channel, links)
            elapsed = now - then
            rows = aggregate(old, new, elapsed)
            enrich(rows, links, apps, asn_lookup, hostnames)
            write(influx, line_protocol(rows, links, time.time_ns(), elapsed, duration))
            old, then = new, now
            if args.once:
                return
    finally:
        if client is not None:
            client.close()
        asn_lookup.close()
        if hostnames is not None:
            hostnames.close()


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        # Exception bodies may disclose URLs, credentials or session data.
        LOG.error('Collection stopped (%s); no successful heartbeat written', type(exc).__name__)
        raise SystemExit(1)
