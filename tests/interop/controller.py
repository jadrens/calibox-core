"""Real CLI checks for user accounting, DNS, delay, reload and verified updates."""

import base64
import hashlib
import http.client
import io
import json
import secrets
import os
import sys
import time
from contextlib import ExitStack
from websockets.sync.client import connect
from websockets.exceptions import ConnectionClosed, InvalidStatus
import socket
import tempfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode

from tls_echo import launch, port

LOCAL = '127.0.0.1'


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        content = self.server.files.get(self.path, b'')
        self.send_response(200 if content else 204)
        self.send_header('Content-Length', str(len(content)))
        self.end_headers()
        self.wfile.write(content)


def authenticate(entry, password):
    client = socket.create_connection((LOCAL, entry), timeout=4)
    client.sendall(bytes([5, 1, 2]))
    assert client.recv(2, socket.MSG_WAITALL) == bytes([5, 2])
    client.sendall(b'\x01\x05alice' + bytes([len(password)]) + password.encode())
    assert client.recv(2, socket.MSG_WAITALL) == bytes([1, 0])
    return client


def wait_for_count(api, count):
    for _ in range(80):
        active = api('/connections')['connections']
        if len(active) == count:
            return active
        time.sleep(0.025)
    raise AssertionError((len(active), count))


def check_connections(api, entry):
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        listener.bind((LOCAL, 0))
        listener.listen()
        listener.settimeout(3)

        def tunnel():
            client = stack.enter_context(socket.create_connection((LOCAL, entry), timeout=3))
            host = f'{LOCAL}:{listener.getsockname()[1]}'
            client.sendall(f'CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n'.encode())
            assert b' 200 ' in client.recv(4096)
            peer = stack.enter_context(listener.accept()[0])
            peer.settimeout(3)
            return client, peer

        api('/configs', 'PATCH', {'mode': 'Direct', 'unknown': True}, 400)
        assert api('/configs')['mode'] == 'rule'
        first, origin = tunnel()
        row, = wait_for_count(api, 1)
        assert row['chains'] == ['DIRECT', 'pool', 'outer']
        assert (row['rule'], row['rulePayload']) == ('IN-NAME', 'anonymous')
        meta = row['metadata']
        assert meta['uid'] == os.getuid() and meta['process'] and meta['processPath']
        assert Path(meta['processPath']).samefile(sys.executable)
        api('/proxies/GLOBAL', 'PUT', {'name': 'outer'}, 204)
        api('/configs', 'PATCH', {'mode': 'Global'}, 204)
        second, origin2 = tunnel()
        assert wait_for_count(api, 2)[1]['chains'] == ['DIRECT', 'pool', 'outer', 'GLOBAL']
        api('/proxies/pool', 'PUT', {'name': 'REJECT'}, 204)
        assert api('/configs')['mode'] == 'global'
        with socket.create_connection((LOCAL, entry), timeout=3) as blocked:
            blocked.sendall(b'CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: localhost\r\n\r\n')
            assert b' 502 ' in blocked.recv(4096)
        api('/configs', 'PATCH', {'mode': 'Direct', 'find-process': 'on-demand'}, 204)
        third, origin3 = tunnel()
        current = wait_for_count(api, 3)
        assert current[0]['chains'] == row['chains'] and current[2]['chains'] == ['DIRECT']
        origin.shutdown(socket.SHUT_WR)
        assert first.recv(1) == b''
        api('/connections/' + row['id'], 'DELETE', status=204)
        assert origin.recv(1) == b''
        wait_for_count(api, 2)
        api('/connections/' + row['id'], 'DELETE', status=404)
        second.sendall(b'x')
        assert origin2.recv(1) == b'x'
        api('/connections', 'DELETE', status=204)
        assert all(sock.recv(1) == b'' for sock in [second, third, origin2, origin3])
        wait_for_count(api, 0)
        api('/configs', 'PATCH', {'mode': 'Rule', 'find-process': 'always'}, 204)
        api('/proxies/pool', 'PUT', {'name': 'DIRECT'}, 204)
        print('Rule/Global/Direct, process metadata, nested chains, half-close and bulk DELETE OK')


def check_account(api, socks, http_port, password):
    with socket.socket(type=socket.SOCK_DGRAM) as udp, socket.socket(type=socket.SOCK_DGRAM) as origin:
        origin.bind((LOCAL, 0))
        origin.settimeout(3)
        udp.settimeout(3)
        with authenticate(socks, password) as client:
            client.sendall(bytes([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]))
            reply = client.recv(10, socket.MSG_WAITALL)
            assert reply[:4] == bytes([5, 0, 0, 1])
            header = bytes([0, 0, 0, 1, 127, 0, 0, 1]) + origin.getsockname()[1].to_bytes(2)
            udp.sendto(header + b'ping', (LOCAL, int.from_bytes(reply[-2:])))
            data, peer = origin.recvfrom(64)
            assert data == b'ping'
            origin.sendto(b'pong', peer)
            assert udp.recv(64) == header + b'pong'
            row, = wait_for_count(api, 1)
            assert row['metadata']['network'] == 'udp' and row['rule'] == 'MATCH'
            api('/connections/' + row['id'], 'DELETE', status=204)
            wait_for_count(api, 0)
            user = api('/users')['users']['alice']
            assert (user['id'], user['upload'], user['download'], user['remaining']) == ('7', 4, 4, 4)
    with socket.socket() as listener:
        listener.bind((LOCAL, 0))
        listener.listen()
        listener.settimeout(3)
        host = f'{LOCAL}:{listener.getsockname()[1]}'
        basic = base64.b64encode(f'alice:{password}'.encode()).decode()
        with socket.create_connection((LOCAL, http_port), timeout=3) as client:
            client.sendall((f'CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n'
                            f'Proxy-Authorization: Basic {basic}\r\n\r\n').encode())
            assert b' 200 ' in client.recv(4096)
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(3)
                client.sendall(b'abcdefgh')
                assert peer.recv(4, socket.MSG_WAITALL) == b'abcd'
                assert peer.recv(1) == b''
        user = api('/users')['users']['alice']
        assert (user['upload'], user['download'], user['remaining']) == (8, 4, 0)
        with authenticate(socks, password) as client:
            client.sendall(bytes([5, 1, 0, 1, 127, 0, 0, 1]) + listener.getsockname()[1].to_bytes(2))
            assert client.recv(2, socket.MSG_WAITALL)[1] != 0


def check(origin, directory):
    secret, password = secrets.token_hex(20), secrets.token_hex(12)
    socks, http_port, dns, controller, entry = (port() for _ in range(5))
    base = f'http://{LOCAL}:{origin.server_port}'
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, 'w') as bundle:
        bundle.writestr('index.html', 'example')
    origin.files = {'/ui': archive.getvalue(), '/geoip': b'ip', '/geosite': b'site'}
    config = {
        'perf': {'route': {'find-process': 'always', 'find-socket': 'always'}},
        'config': {
            'data-dir': str(directory),
            'updates': {path[1:]: {'url': base + path}
                        for path in origin.files},
        },
        'api': {
            'enable': True, 'listen': f'{LOCAL}:{controller}', 'secret': secret,
        },
        'users': [{'name': 'alice', 'id': 7, 'short-password': password, 'traffic-limit': 12}],
        'inbounds': [
            {'name': 's', 'listen': f'{LOCAL}:{socks}', 'type': 'socks5',
             'users': [{'username': 'local', 'password': secrets.token_hex(8)}, {'user': {'id': 7}}]},
            {'name': 'h', 'listen': f'{LOCAL}:{http_port}', 'type': 'http', 'users': [{'user': 'alice'}]},
            {'name': 'anonymous', 'listen': f'{LOCAL}:{entry}', 'type': 'http'},
        ],
        'dns': {'listen': f'{LOCAL}:{dns}', 'fake-ip-filter': ['+.lan', 'LOCALHOST.'],
                'fake-ip': {'mode': 'sequential'}},
        'groups': [{'name': 'pool', 'type': 'select', 'proxies': ['DIRECT', 'REJECT']},
                   {'name': 'outer', 'type': 'select', 'proxies': ['pool']}],
        'route': ['IN-NAME,anonymous,outer', 'MATCH,DIRECT'],
    }

    def api(path, method='GET', body=None, status=200):
        conn = http.client.HTTPConnection(LOCAL, controller, timeout=5)
        try:
            conn.request(method, path, None if body is None else json.dumps(body),
                         {'Authorization': 'Bearer ' + secret, 'Content-Type': 'application/json'})
            response = conn.getresponse()
            assert response.status == status, (method, path, response.status, status)
            raw = response.read()
            assert secret.encode() not in raw and password.encode() not in raw
            return json.loads(raw) if raw else None
        finally:
            conn.close()

    with launch(config) as proc, ExitStack() as streams:
        ws_url = f'ws://{LOCAL}:{controller}'
        for endpoint in ['/logs', '/memory']:
            try:
                connect(ws_url + endpoint, open_timeout=3)
            except InvalidStatus as denied:
                assert denied.response.status_code == 401
            else:
                raise AssertionError('missing WebSocket authentication')
        logs, memory = [streams.enter_context(connect(ws_url + path, open_timeout=3,
                        additional_headers={'Authorization': 'Bearer ' + secret}))
                        for path in ['/logs', '/memory']]
        sample = json.loads(memory.recv(timeout=3))
        assert sample['inuse'] > 0 and sample['oslimit'] >= 0
        check_connections(api, entry)
        event = logs.recv(timeout=3)
        assert secret not in event and password not in event and json.loads(event)['payload']
        check_account(api, socks, http_port, password)
        print('Shared HTTP + SOCKS5 UDP quota and redaction OK')
        assert api('/dns/query?name=localhost&type=A')['Answer'][0]['data'] == LOCAL
        name = '/dns/query?name=example.test&type=1'
        lease = api(name)['Answer']
        api('/cache/dns/flush', 'POST', status=204)
        assert lease == api(name)['Answer']
        params = urlencode({'url': base + '/ok', 'timeout': 1000, 'expected': '204'})
        assert api('/proxies/DIRECT/delay?' + params)['delay'] > 0
        group = api('/group/pool/delay?' + params)
        assert group['DIRECT'] > 0 and group['REJECT'] == 0
        assert len(api('/proxies/DIRECT')['history']) == 2
        assert api('/proxies/pool')['history'][-1]['delay'] == group['DIRECT']
        api('/proxies/DIRECT/delay?' + params.replace('204', '500'), status=504)
        assert api('/proxies/DIRECT')['history'][-1]['delay'] == 0
        print('DNS, cache isolation, real delay and history OK')
        api('/configs', 'PUT', {'payload': 'invalid'}, 400)
        with socket.socket() as busy:
            busy.bind((LOCAL, 0))
            busy.listen()
            conflict = dict(config, inbounds=config['inbounds'] + [
                dict(name='busy', type='http', listen=f'{LOCAL}:{busy.getsockname()[1]}')])
            api('/configs', 'PUT', {'payload': json.dumps(conflict)}, 500)
        assert api('/rules')['rules'][-1]['proxy'] == 'DIRECT'
        for ws in [logs, memory]:
            try:
                for _ in range(30):
                    ws.recv(timeout=2)
            except ConnectionClosed:
                continue
            raise AssertionError('old WebSocket still active')
        print('Log and memory streams, authorization and generation shutdown OK')
        changed = dict(config, route=['MATCH,REJECT'])
        api('/configs', 'PUT', {'payload': json.dumps(changed)}, 204)
        assert api('/rules')['rules'][0]['proxy'] == 'REJECT'
        api('/restart', 'POST', status=204)
        assert api('/rules')['rules'][-1]['proxy'] == 'DIRECT'
        assert api('/users')['users']['alice']['remaining'] == 0
        assert api('/proxies/GLOBAL')['now'] == 'outer'
        assert proc.poll() is None
        print('Reload, bind rollback, restart and preserved account OK')
        api('/upgrade', 'POST', status=501)
        api('/upgrade/ui', 'POST', status=204)
        api('/upgrade/geo', 'POST', status=204)
        assert (directory / 'ui/index.html').read_text() == 'example'
        assert (directory / 'geoip.dat').read_bytes() == b'ip'
        assert (directory / 'geosite.dat').read_bytes() == b'site'
        origin.files['/geosite'] = b''
        api('/upgrade/geo', 'POST', status=500)
        assert (directory / 'geosite.dat').read_bytes() == b'site'
        print('Verified UI and paired Geo updates, download failure rollback OK')

    with launch(config):
        assert api('/proxies/GLOBAL')['now'] == 'outer'
        print('Fresh process restored selection OK')


if __name__ == '__main__':
    with ThreadingHTTPServer((LOCAL, 0), Origin) as server, tempfile.TemporaryDirectory() as folder:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            check(server, Path(folder))
        finally:
            server.shutdown()
