"""Non-blocking destination enrichment; no URLs or raw traffic are persisted."""
import hashlib
import http.client
import ipaddress
import json
import os
import re
import ssl
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.cookies import SimpleCookie
from pathlib import Path

import dns.resolver


class ASNLookup:
    def __init__(self, path, enabled=True):
        if type(enabled) is not bool:
            raise ValueError('enabled must be a boolean')
        self.path = Path(path)
        self.enabled = enabled
        self.lock = threading.Lock()
        self.pending = set()
        self.pool = ThreadPoolExecutor(max_workers=3)
        try:
            value = json.loads(self.path.read_text())
            self.cache = value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            self.cache = {}

    @staticmethod
    def txt(name):
        return b''.join(next(iter(dns.resolver.resolve(name, 'TXT', lifetime=3))).strings).decode()

    def lookup(self, ip):
        try:
            asn = self.txt('.'.join(reversed(ip.split('.'))) + '.origin.asn.cymru.com').split('|')[0].strip().split()[0]
            if not asn.isdigit():
                raise ValueError('Invalid ASN')
            name = self.txt('AS' + asn + '.asn.cymru.com').split('|')[-1].strip()
            value, ttl = 'AS' + asn + ' ' + name, 7 * 86400
        except Exception:
            value, ttl = 'Indisponível', 300
        with self.lock:
            now = time.time()
            self.cache = {k: v for k, v in self.cache.items() if isinstance(v, list) and len(v) == 2 and isinstance(v[1], (int, float)) and v[1] > now}
            self.cache[ip] = [value, now + ttl]
            if len(self.cache) > 10000:
                self.cache = dict(sorted(self.cache.items(), key=lambda pair: pair[1][1], reverse=True)[:10000])
            self.pending.discard(ip)
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                temp = self.path.with_suffix('.tmp')
                temp.write_text(json.dumps(self.cache, ensure_ascii=False))
                temp.replace(self.path)
            except OSError:
                pass

    def get(self, ip):
        if ip == '-':
            return '-'
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return 'IP inválido'
        if address.version != 4 or not address.is_global:
            return 'Rede privada/reservada'
        with self.lock:
            entry = self.cache.get(ip)
            if isinstance(entry, list) and len(entry) == 2 and isinstance(entry[1], (int, float)) and entry[1] > time.time():
                return str(entry[0])
            if not self.enabled:
                return '-'
            if ip not in self.pending and len(self.pending) < 60:
                self.pending.add(ip)
                self.pool.submit(self.lookup, ip)
        return 'Consultando...'

    def close(self):
        self.pool.shutdown(wait=False, cancel_futures=True)


class FortiLogClient:
    """HTTPS client with CA/hostname validation and an optional additional SHA-256 pin."""
    def __init__(self, config, fingerprint):
        self.config = config
        self.fingerprint = fingerprint.strip().lower()
        if self.fingerprint and not re.fullmatch(r'[0-9a-f]{64}', self.fingerprint):
            raise ValueError('Invalid SHA-256 pin')
        self.cookies = ''

    def request(self, path, body=None):
        conn = http.client.HTTPSConnection(self.config['host'], int(self.config.get('https_port', 443)), timeout=5, context=ssl.create_default_context(cafile=self.config.get('ca_file')))
        try:
            conn.connect()
            actual = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
            if self.fingerprint and actual != self.fingerprint:
                raise ssl.SSLError('FortiGate certificate pin mismatch')
            headers = {'Cookie': self.cookies}
            if body is not None:
                headers['Content-Type'] = 'application/x-www-form-urlencoded'
            conn.request('POST' if body is not None else 'GET', path, body=body, headers=headers)
            response = conn.getresponse()
            for key, value in response.getheaders():
                if key.lower() == 'set-cookie':
                    cookie = SimpleCookie()
                    cookie.load(value)
                    current = SimpleCookie()
                    current.load(self.cookies)
                    for name, morsel in cookie.items():
                        current[name] = morsel.value
                    self.cookies = '; '.join(name + '=' + item.coded_value for name, item in current.items())
            content = response.read(2 * 1024 * 1024)
            return response.status, content
        finally:
            conn.close()

    def login(self):
        body = urllib.parse.urlencode({'username': self.config['username'], 'secretkey': os.environ['OBSERVER_SSH_PASSWORD'], 'ajax': '1'})
        status, content = self.request('/logincheck', body)
        if status != 200 or not content.startswith(b'1'):
            raise RuntimeError('FortiGate read-only log authentication failed')

    def hostname(self, key):
        serial, link, src, sport, dst, dport, proto = key
        if not self.cookies:
            self.login()
        query = urllib.parse.urlencode([
            ('rows', '4'), ('filter', 'sessionid==' + str(int(serial, 16))),
            ('filter', 'srcip==' + src), ('filter', 'dstip==' + dst)])
        path = '/api/v2/log/memory/webfilter?' + query
        status, content = self.request(path)
        if status in (401, 403):
            self.cookies = ''
            self.login()
            status, content = self.request(path)
        if status != 200:
            raise RuntimeError('Read-only hostname query failed')
        data = json.loads(content)
        domains = []
        for row in data.get('results', []):
            # Validate the entire observable flow, not just the shared CDN IP.
            exact = (str(row.get('sessionid')) == str(int(serial, 16)) and row.get('srcip') == src and row.get('dstip') == dst
                     and str(row.get('srcport')) == sport and str(row.get('dstport')) == dport and str(row.get('proto')) == proto)
            if exact and row.get('action') in ('passthrough', 'allow', 'allowed', 'monitor') and row.get('hostname'):
                name = str(row['hostname']).replace('\n', '').replace('\r', '')[:253]
                if name not in domains:
                    domains.append(name)
        return ', '.join(domains[:3]) if domains else 'Não observado'

    def close(self):
        if self.cookies:
            try:
                self.request('/logout')
            except Exception:
                pass


class HostnameLookup:
    def __init__(self, config, fingerprint):
        self.client = FortiLogClient(config, fingerprint)
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.lock = threading.Lock()
        self.cache = {}
        self.pending = set()
        self.budget = 0

    def begin_batch(self):
        with self.lock:
            now = time.time()
            self.cache = {k: v for k, v in self.cache.items() if v[1] > now}
            self.budget = 6

    def lookup(self, key):
        try:
            value = self.client.hostname(key)
            ttl = 1800 if value != 'Não observado' else 300
        except Exception:
            value, ttl = 'Indisponível', 300
        with self.lock:
            self.cache[key] = (value, time.time() + ttl)
            self.pending.discard(key)

    def get(self, key):
        if key is None:
            return '-'
        with self.lock:
            if key in self.cache and self.cache[key][1] > time.time():
                return self.cache[key][0]
            if key not in self.pending and len(self.pending) < 12 and self.budget > 0:
                self.budget -= 1
                self.pending.add(key)
                self.pool.submit(self.lookup, key)
            return 'Consultando...' if key in self.pending else 'Não observado'

    def close(self):
        self.pool.shutdown(wait=True, cancel_futures=True)
        self.client.close()
