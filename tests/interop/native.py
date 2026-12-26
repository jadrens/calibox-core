"""Run loopback protocol tests against the standalone Rust binary."""

import base64
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import time
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import uuid

from cryptography.hazmat.primitives.asymmetric import x25519
from tls_echo import certificate_pair, encode, fd, launch, port

LOCAL = '127.0.0.1'


def validate(config, valid):
    with tempfile.TemporaryDirectory() as directory:
        config_fd = fd(json.dumps(config).encode())
        path = Path(directory) / 'test.yaml'
        path.symlink_to(f'/proc/self/fd/{config_fd}')
        try:
            result = subprocess.run(['target/debug/calibox-core', '--check', '-c', str(path)],
                                    pass_fds=(config_fd,), capture_output=True, timeout=10, env=dict(os.environ, PATH=''))
        finally:
            os.close(config_fd)
    assert (result.returncode == 0) == valid, f'--check exited with status {result.returncode}, expected valid={valid}'
    assert b'private-marker' not in result.stderr + result.stdout


def pair(inbound, outbound):
    entry = port()
    config = {
        'dns': {'enable': False},
        'inbounds': [{'name': 'app', 'type': 'socks5', 'listen': f'{LOCAL}:{entry}'}, inbound],
        'outbounds': [outbound],
        'route': ['IN-NAME,app,relay-out', 'IN-NAME,relay,DIRECT', 'MATCH,REJECT'],
    }
    return entry, config


def socks(entry, command, target):
    control = socket.create_connection((LOCAL, entry), timeout=6)
    control.sendall(b'\x05\x01\x00')
    assert control.recv(2, socket.MSG_WAITALL) == b'\x05\x00'
    control.sendall(bytes([5, command, 0]) + target)
    response = control.recv(10, socket.MSG_WAITALL)
    assert response[:2] == b'\x05\x00', f'SOCKS5 command {command} reply prefix {response[:2].hex()}'
    return control, int.from_bytes(response[-2:], 'big')


def receive(sock, size):
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        assert chunk, 'unexpected TCP EOF'
        result.extend(chunk)
    return result


def verify_tcp(entry):
    with socket.socket() as origin:
        origin.bind((LOCAL, 0))
        origin.listen()
        origin.settimeout(12)
        target = b'\x03\x09localhost' + origin.getsockname()[1].to_bytes(2, 'big')
        client, _ = socks(entry, 1, target)
        with client:
            payload = b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n'
            client.sendall(payload)
            dest, _ = origin.accept()
            with dest:
                dest.settimeout(6)
                assert receive(dest, len(payload)) == payload
                dest.sendall(payload)
                assert receive(client, len(payload)) == payload


def server_first(entry):
    with socket.socket() as origin:
        origin.bind((LOCAL, 0))
        origin.listen()
        origin.settimeout(4)
        target = bytes([1]) + socket.inet_aton(LOCAL) + origin.getsockname()[1].to_bytes(2, 'big')
        client, _ = socks(entry, 1, target)
        with client, origin.accept()[0] as server:
            server.sendall(b'greeting')
            assert receive(client, 8) == b'greeting'
            client.sendall(b'ok')
            assert receive(server, 2) == b'ok'


def reject_user(entry):
    with socket.socket() as origin:
        origin.bind((LOCAL, 0))
        origin.listen()
        origin.settimeout(0.25)
        target = bytes([1]) + socket.inet_aton(LOCAL) + origin.getsockname()[1].to_bytes(2, 'big')
        client, _ = socks(entry, 1, target)
        with client:
            client.sendall(b'request')
            try:
                assert not client.recv(1)
            except ConnectionResetError:
                pass
        try:
            origin.accept()
        except TimeoutError:
            return
        raise AssertionError('invalid credentials reached origin')


def verify_udp(entry):
    with socket.socket(type=socket.SOCK_DGRAM) as origin, socket.socket(type=socket.SOCK_DGRAM) as app:
        origin.settimeout(12)
        app.settimeout(6)
        origin.bind((LOCAL, 0))
        control, udp_port = socks(entry, 3, b'\1' + bytes(6))
        with control:
            target = b'\1' + socket.inet_aton(LOCAL) + origin.getsockname()[1].to_bytes(2, 'big')
            payload = os.urandom(256)
            app.sendto(bytes(3) + target + payload, (LOCAL, udp_port))
            data, source = origin.recvfrom(4096)
            assert data == payload
            origin.sendto(data, source)
            origin.sendto(b'second', source)
            assert app.recv(4096)[10:] == payload
            assert app.recv(4096)[10:] == b'second'
            for packet in [b'one', b'two']:
                app.sendto(bytes(3) + target + packet, (LOCAL, udp_port))
            packets = [origin.recvfrom(4096) for _ in range(2)]
            assert {addr for _, addr in packets} == {source}, 'UDP source changed'
            assert {data for data, _ in packets} == {b'one', b'two'}
            origin.sendto(b'after burst', source)
            assert app.recv(4096)[10:] == b'after burst'


def verify_xudp(entry):
    def header(origin):
        return bytes(3) + b'\x01' + socket.inet_aton(LOCAL) + origin.getsockname()[1].to_bytes(2, 'big')

    control, udp_port = socks(entry, 3, b'\1' + bytes(6))
    with control, socket.socket(type=socket.SOCK_DGRAM) as app, \
            socket.socket(type=socket.SOCK_DGRAM) as first, \
            socket.socket(type=socket.SOCK_DGRAM) as second, \
            socket.socket(type=socket.SOCK_DGRAM) as third:
        for sock in (app, first, second, third):
            sock.settimeout(6)
            sock.bind((LOCAL, 0))
        for origin in (first, second):
            app.sendto(header(origin) + b'probe', (LOCAL, udp_port))
        data, external = first.recvfrom(128)
        assert data == b'probe'
        assert second.recvfrom(128) == (b'probe', external)
        for origin in (second, third, first):
            origin.sendto(b'reply', external)
            assert app.recv(128) == header(origin) + b'reply'
    print('XUDP shared endpoint across targets and third-party peer OK')


def verify_http3(relay, cert):
    cert_fd = fd(cert)
    try:
        response = subprocess.run([
            'curl', '-q', '--noproxy', '*', '--http3-only', '--max-time', '3', '-sS', '-i',
            '--cacert', f'/proc/self/fd/{cert_fd}', '--resolve', f'localhost:{relay}:127.0.0.1',
            f'https://localhost:{relay}/',
        ], pass_fds=(cert_fd,), capture_output=True, check=True)
    finally:
        os.close(cert_fd)
    assert b'HTTP/3 200' in response.stdout
    assert b'x-test: ok' in response.stdout.lower() and response.stdout.endswith(b'test')


def tunneled_http3(entry):
    # The loopback shim only wraps curl's QUIC datagrams in SOCKS5 UDP headers.
    # A separate, certificate-verified HTTP/3 origin receives the proxied traffic.
    cert, key = certificate_pair()
    origin = int(os.environ.get("TEST_H3_PORT", 0)) or port()
    site = {'name': 'site', 'type': 'hy2', 'listen': f'{LOCAL}:{origin}',
            'users': [{'auth': secrets.token_hex(18)}],
            'tls': {'certs': [{'cert': cert.decode().splitlines(),
                              'key': key.decode().splitlines()}]},
            'security': {'type': 'masque',
                         'config': {'type': 'string', 'content': 'test', 'headers': {'X-Test': 'ok'},
                                    'status-code': 200}}}
    ready = {'type': 'socks5', 'name': 'ready', 'listen': f'{LOCAL}:{port()}'}
    config = {'inbounds': [ready, site], 'dns': {'enable': False}, 'route': ['MATCH,REJECT']}
    control, relay = socks(entry, 3, bytes([1]) + bytes(6))
    with control, launch(config), socket.socket(type=socket.SOCK_DGRAM) as shim:
        shim.bind((LOCAL, 0))
        shim.settimeout(0.1)
        header = bytes([0, 0, 0, 1]) + socket.inet_aton(LOCAL) + origin.to_bytes(2, 'big')
        done = threading.Event()

        sent = received = 0

        def forward():
            nonlocal sent, received
            client = None
            while not done.is_set():
                try:
                    packet, addr = shim.recvfrom(65535)
                except TimeoutError:
                    continue
                if addr == (LOCAL, relay):
                    assert packet.startswith(header)
                    shim.sendto(packet[len(header):], client)
                    received += 1
                else:
                    client = addr
                    shim.sendto(header + packet, (LOCAL, relay))
                    sent += 1

        with ThreadPoolExecutor(max_workers=1) as pool:
            worker = pool.submit(forward)
            try:
                verify_http3(shim.getsockname()[1], cert)
            except subprocess.CalledProcessError as error:
                raise AssertionError(
                    f'HTTP/3 curl exit {error.returncode}, SOCKS5 datagrams sent={sent} received={received}'
                ) from error
            finally:
                done.set()
                worker.result()


def udp_stats():
    entry, api = port(), port()
    config = {
        'inbounds': [dict(name='app', type='socks5', listen=f'{LOCAL}:{entry}')],
        'groups': [dict(name='selected', type='select', proxies=['DIRECT', 'REJECT'])],
        'route': ['LUA,select.lua,selected', 'MATCH,REJECT'],
        'config': {}, 'api': {'enable': True, 'listen': f'{LOCAL}:{api}'}, 'dns': {'enable': False},
    }
    def request(method='GET', path='/connections', body=None):
        conn = http.client.HTTPConnection(LOCAL, api, timeout=2)
        try:
            conn.request(method, path, body, {'Content-Type': 'application/json'})
            response = conn.getresponse()
            assert response.status in (200, 204)
            return json.loads(response.read()) if method == 'GET' else None
        finally:
            conn.close()

    with tempfile.TemporaryDirectory() as data:
        config['config']['data-dir'] = data
        (Path(data) / 'select.lua').write_text('return function(f) return f.network == "udp" end')
        with launch(config), socket.socket(type=socket.SOCK_DGRAM) as origin, socket.socket(type=socket.SOCK_DGRAM) as app:
            origin.bind((LOCAL, 0))
            origin.settimeout(2)
            app.settimeout(2)
            control, relay = socks(entry, 3, bytes([1]) + bytes(6))
            with control:
                header = bytes(3) + bytes([1]) + socket.inet_aton(LOCAL) + origin.getsockname()[1].to_bytes(2, 'big')
                for i in range(2):
                    app.sendto(header + b'abc', (LOCAL, relay))
                    data, addr = origin.recvfrom(128)
                    assert data == b'abc'
                    for reply in (b'one', b'next'):
                        origin.sendto(reply, addr)
                        assert app.recv(128) == header + reply
                    if i == 0:
                        request('PUT', '/proxies/selected', '{"name":"REJECT"}')
                session, = request()['connections']
                assert session['chains'] == ['DIRECT', 'selected'] and session['metadata']['network'] == 'udp'
                assert session['rule'].upper() == 'LUA' and session['rulePayload'] == 'select.lua'
                assert (session['upload'], session['download']) == (6, 14)
            for _ in range(100):
                state = request()
                if not state['connections']:
                    break
                time.sleep(0.02)
            assert not state['connections']
            assert (state['uploadTotal'], state['downloadTotal']) == (6, 14)
            assert state['inbounds']['app'] == state['outbounds']['DIRECT'] == {'upload': 6, 'download': 14}
            print('Lua UDP group switch and closed totals ok')


def verify_account(entry, config):
    """Use the same login on both sides. calibox connects to itself here, so each of the two
    connections counts once: the first for its outbound, the second for its inbound."""
    import copy
    cfg = copy.deepcopy(config)
    inbound, outbound = cfg['inbounds'][1], cfg['outbounds'][0]
    account = {'name': 'relay-user', 'id': 42, 'traffic-limit': 4096}
    if outbound['type'] == 'vless':
        account['uuid'] = outbound.pop('uuid')
        account['short-id'] = outbound['transport']['config'].pop('short-id')
        inbound['transport']['config'].pop('short-ids')
        inbound['users'][1].pop('uuid')
        inbound['users'][1]['user'] = 'relay-user'
    else:
        account['password'] = outbound.pop('password')
        if outbound['type'] == 'hy2':
            inbound['users'][1] = {'user': 'relay-user'}
        else:
            inbound.pop('password')
            inbound['user'] = 'relay-user'
    outbound['user'] = {'id': 42}
    cfg['users'] = [account]
    api = port()
    api_cfg = cfg.setdefault('api', {})
    api_cfg['enable'] = True
    api_cfg['listen'] = f'{LOCAL}:{api}'
    with launch(cfg):
        verify_tcp(entry)
        verify_udp(entry)
        conn = http.client.HTTPConnection(LOCAL, api, timeout=3)
        try:
            conn.request('GET', '/users')
            response = conn.getresponse()
            assert response.status == 200
            body = response.read()
            for key in ('uuid', 'short-id', 'password'):
                if key in account:
                    assert account[key].encode() not in body
            stats = json.loads(body)['users']['relay-user']
            tcp = len(b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n')
            assert stats['upload'] == 2 * (tcp + 256 + len(b'onetwo'))
            assert stats['download'] == 2 * (tcp + 256 + len(b'secondafter burst'))
            assert stats['remaining'] == 4096 - stats['upload'] - stats['download']
        finally:
            conn.close()
    print(outbound['type'], 'global account TCP + UDP totals and redaction OK')


def native_shadowsocks():
    for kind, cipher, size in [('ss', 'aes-128-gcm', 16), ('ss', 'aes-256-gcm', 32),
                               ('ss', 'chacha20-ietf-poly1305', 32),
                               ('ss2022', '2022-blake3-aes-128-gcm', 16),
                               ('ss2022', '2022-blake3-aes-256-gcm', 32),
                               ('ss2022', '2022-blake3-chacha20-poly1305', 32)]:
        relay = port()
        shared = dict(type=kind, cipher=cipher, password=base64.b64encode(secrets.token_bytes(size)).decode())
        inbound = dict(shared, name='relay', listen=f'{LOCAL}:{relay}')
        outbound = dict(shared, name='relay-out', server=LOCAL, port=relay)
        entry, config = pair(inbound, outbound)
        validate(config, True)
        with launch(config):
            verify_tcp(entry)
            server_first(entry)
            verify_udp(entry)
        verify_account(entry, config)
        outbound['password'] = base64.b64encode(secrets.token_bytes(size)).decode()
        with launch(config):
            reject_user(entry)
        print(kind, cipher, 'TCP, UDP and bad password rejection ok')


def native_hy2():
    cert, key = map(fd, certificate_pair())
    try:
        auth = secrets.token_hex(16)
        relay = port()
        shared = {'type': 'hy2',
                  'ext': {'enable-zero-rtt': True},
                  'quic': {'congestion': 'bbr', 'max-idle-timeout': 30,
                           'keep-alive-period': 8, 'max-incoming-streams': 32,
                           'max-stream-receive-window': 1048576, 'disable-gso': True}}
        ca = f'/proc/{os.getpid()}/fd/{cert}'
        inbound = dict(shared, name='relay', listen=f'{LOCAL}:{relay}',
                       tls={'certs': [{'cert-file': ca,
                                       'key-file': f'/proc/{os.getpid()}/fd/{key}'}]})
        inbound.update({'users': [{'auth': secrets.token_hex(16)}, {'auth': auth}],
                        'udp-idle-timeout': 30})
        outbound = dict(shared, name='relay-out', server=LOCAL, port=relay, password=auth,
                        tls={'ca-file': ca, 'server-name': 'localhost'})
        entry, config = pair(inbound, outbound)
        validate(config, True)
        extended = {'security': {'type': 'obfs', 'config': {'type': 'salamander', 'password': secrets.token_hex(8)}}}
        masq = {'type': 'proxy', 'url': 'http://127.0.0.1:1444', 'enable-rewrite-host': True}
        hop = {'ext': shared['ext'] | {'hop-ports': '20000-20001'}}
        listener_obfs = inbound | extended | hop
        listener_masq = inbound | hop | {'security': {'type': 'masque', 'config': masq}}
        node = outbound | extended | {
            'ext': hop['ext'] | {'hop-interval': 5, 'enable-zero-rtt': False},
            'tls': outbound['tls'] | {'pin-sha256': secrets.token_hex(32)}}
        validate(dict(config, inbounds=[config['inbounds'][0], listener_obfs], outbounds=[node]), True)
        validate(dict(config, inbounds=[config['inbounds'][0], listener_masq], outbounds=[node]), True)
        validate(dict(config, inbounds=[config['inbounds'][0], listener_obfs | {'masquerade': masq}], outbounds=[node]), False)
        validate(dict(config, inbounds=[config['inbounds'][0], listener_masq | {'obfs': extended['security']['config']}], outbounds=[node]), False)
        validate(dict(config, inbounds=[config['inbounds'][0], listener_obfs], outbounds=[node | {'security': {'type': 'masque'}}]), False)
        for invalid in [{'tls': outbound['tls'] | {'disable-cert-verify': True}}, {'ext': {'hop-interval': 10}},
                        {'tls': {'pin-sha256': 'invalid'}}, {'sni': 'localhost'},
                        {'version': 1}, {'version': 2}, {'quic': {'congestion': 'reno', 'bbr-profile': 'aggressive'}},
                        {'quic': {'congestion': 'brutal'}}, {'quic': {'brutal': {'up': '10 Mbps'}}},
                        {'quic': {'congestion': 'brutal', 'brutal-up': '10 Mbps'}},
                        {'quic': {'keep-alive-period': 61}}]:
            validate(dict(config, outbounds=[outbound | invalid]), False)
        verify_account(entry, config)
        for profile in ('standard', 'aggressive', 'brutal', 'force-brutal'):
            shared['ext']['enable-zero-rtt'] = profile == 'standard'
            if profile in ('brutal', 'force-brutal'):
                shared['quic'].pop('bbr-profile', None)
                shared['quic'].update({'congestion': profile,
                                       'brutal': {'up': '96 Mbps', 'down': '64 Mbps',
                                                  'disable-loss-compensation': profile == 'force-brutal'}})
            else:
                shared['quic'].pop('brutal', None)
                shared['quic']['congestion'] = 'bbr'
                shared['quic']['bbr-profile'] = profile
            print('testing native HY2', profile, flush=True)
            with launch(config):
                verify_tcp(entry)
                verify_udp(entry)
                tunneled_http3(entry)
                print('native HY2', profile, 'multi-reply UDP and tunneled HTTP/3 ok')
    finally:
        os.close(cert)
        os.close(key)


def many_nodes():
    # Synthetic, loopback-only endpoints. No real subscription required.
    nodes = []
    for i in range(48):
        nodes.append(dict(name=f'h{i}', type='hy2', server=LOCAL, port=port(),
                          password=secrets.token_hex(16), quic={'congestion': 'bbr'}))
        key = x25519.X25519PrivateKey.generate().public_key()
        nodes.append({'type': 'vless', 'name': f'v{i}', 'server': LOCAL, 'port': port(),
                      'uuid': str(uuid.uuid4()),
                      'transport': {'type': 'reality', 'config': {
                          'public-key': encode(key.public_bytes_raw()), 'server-name': 'cover.test',
                          'flow': 'xtls-rprx-vision', 'ext': {'enable-dirtls': True, 'splice-secret': secrets.token_hex(16)}}}})
    config = {'dns': {'enable': False}, 'outbounds': nodes, 'route': ['MATCH,REJECT'],
              'inbounds': [{'name': 'app', 'type': 'socks5', 'listen': f'{LOCAL}:{port()}'}]}
    validate(config, True)
    with launch(config) as proc:
        parent = Path(f'/proc/{proc.pid}')
        children = [pid for f in parent.glob('task/*/children') for pid in f.read_text().split()]
        assert not children
        rss = next(line for line in (parent / 'status').read_text().splitlines() if line.startswith('VmRSS:'))
        print(len(nodes), 'nodes, zero children,', rss)
    assert proc.returncode == 0


def verify_tls(entry, version, retry=False, single_origin=False, delayed_hello=False):
    cert, key = certificate_pair()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = version
    cert_file, key_file = fd(cert), fd(key)
    try:
        ctx.load_cert_chain(f'/proc/self/fd/{cert_file}', f'/proc/self/fd/{key_file}')
    finally:
        os.close(cert_file)
        os.close(key_file)
    client_context = ssl.create_default_context(cadata=cert.decode())
    client_context.minimum_version = version
    client_context.maximum_version = ssl.TLSVersion.TLSv1_3 if retry else version
    if retry and version == ssl.TLSVersion.TLSv1_3:
        ctx.set_ecdh_curve('secp384r1')
    with socket.socket() as origin:
        origin.bind((LOCAL, 0))
        origin.listen()
        origin.settimeout(12)

        attempts = []
        connected = threading.Event()
        rounds = 48 if delayed_hello else 1

        def echo():
            for attempt in range(2 if retry else 1):
                with origin.accept()[0] as raw:
                    attempts.append(attempt)
                    connected.set()
                    raw.settimeout(8)
                    try:
                        with ctx.wrap_socket(raw, server_side=True) as tls:
                            for _ in range(rounds):
                                tls.sendall(tls.recv(1024))
                            return
                    except OSError:
                        if not retry or attempt:
                            raise

        thread = threading.Thread(target=echo, daemon=True)
        thread.start()
        target = bytes([3, 9]) + b'localhost' + origin.getsockname()[1].to_bytes(2, 'big')
        client, _ = socks(entry, 1, target)
        if delayed_hello:
            # Withhold ClientHello until the relay has chosen REALITY/Vision.
            assert connected.wait(5), 'Vision fallback did not connect to origin'
        with client_context.wrap_socket(client, server_hostname='localhost') as tls:
            for _ in range(rounds):
                data = os.urandom(64)
                tls.sendall(data)
                assert tls.recv(1024) == data
            print('same VLESS node', tls.version(), 'retry' if retry else 'first attempt', 'verified echo')
        thread.join(timeout=2)
        if single_origin:
            assert attempts == [0], 'unexpected origin redial during TLS upgrade'


def vision():
    with socket.socket() as cover:
        cover.bind((LOCAL, 0))
        cover.listen()
        cover.settimeout(8)
        cert, key = map(fd, certificate_pair('cover.test'))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.set_alpn_protocols(['h2'])
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(f'/proc/self/fd/{cert}', f'/proc/self/fd/{key}')
        os.close(cert)
        os.close(key)

        def serve():
            try:
                conn, _ = cover.accept()
                conn.settimeout(15)
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(1024)
            except OSError:
                pass  # REALITY takes over the handshake after reading ServerHello.

        relay = port()
        sk = x25519.X25519PrivateKey.generate()
        def user_transport(seed):
            return {'type': 'reality', 'config': {'flow': 'xtls-rprx-vision', 'ext': {'vision-seed': seed}}}

        splice_sec = secrets.token_hex(18)
        identity = str(uuid.uuid4())
        short_id = secrets.token_hex(6)
        inbound = {
            'type': 'vless', 'name': 'relay', 'listen': f'{LOCAL}:{relay}',
            'users': [{'uuid': str(uuid.uuid4())}, {'uuid': identity, 'transconf-override': {'ext': {'vision-seed': {'scheme': ['0=128-256', 'stop=2']}}}}],
            'transport': {
                'type': 'reality',
                'config': {
                    'enable-tfo': True, 'server-name': 'cover.test', 'flow': 'xtls-rprx-vision',
                    'target': f'{LOCAL}:{cover.getsockname()[1]}',
                    'private-key': encode(sk.private_bytes_raw()), 'short-ids': [short_id],
                    'ext': {'enable-dirtls': True, 'splice-secret': splice_sec, 'vision-seed': {'packets': 2, 'regular-max': 48}},
                },
            },
        }
        outbound = {
            'type': 'vless', 'name': 'relay-out', 'server': LOCAL, 'port': relay, 'uuid': identity,
            'transport': {
                'type': 'reality',
                'config': {
                    'enable-tfo': True, 'server-name': 'cover.test', 'flow': 'xtls-rprx-vision',
                    'public-key': encode(sk.public_key().public_bytes_raw()), 'short-id': short_id,
                    'ext': {'enable-dirtls': True, 'splice-secret': splice_sec, 'vision-seed': {'packets': 2, 'regular-max': 48}},
                },
            },
        }
        entry, config = pair(inbound, outbound)
        validate(config, True)
        for invalid in [{'packets': 65}, {'packets': 2, 'long-max': 2049}, {'scheme': ['private-marker']},
                        {'packets': 1, 'delay-max-ms': 101}, {'regular-min': 1, 'regular-max': 0, 'packets': 1}]:
            bad_tr = {'type': 'reality', 'config': outbound['transport']['config'] | {
                'ext': {'enable-dirtls': True, 'splice-secret': splice_sec, 'vision-seed': invalid}}}
            validate(dict(config, outbounds=[outbound | {'transport': bad_tr}]), False)
        for invalid in [{'vision-seed': {'packets': 2}}, {'transport': 'reality'},
                        {'transport': user_transport({'packets': 2}) | {'type': 'unsupported'}}]:
            validate(dict(config, outbounds=[outbound | invalid]), False)
        no_seed_tr = {'type': 'reality', 'config': outbound['transport']['config'] | {'ext': {'enable-dirtls': True, 'splice-secret': splice_sec}}}
        validate(dict(config, outbounds=[outbound | {'transport': no_seed_tr}]), True)
        for _ in range(24):
            threading.Thread(target=serve, daemon=True).start()
        invalid_user = dict(inbound['users'][0], **{'vision-seed': {'packets': 1}})
        validate(dict(config, inbounds=[config['inbounds'][0], inbound | {'users': [invalid_user]}]), False)
        with launch(dict(config, outbounds=[outbound | {'uuid': str(uuid.uuid4())}])):
            reject_user(entry)
        with launch(config):
            server_first(entry)
            verify_tls(entry, ssl.TLSVersion.TLSv1_3, delayed_hello=True)
            verify_tls(entry, ssl.TLSVersion.TLSv1_3)
            verify_tls(entry, ssl.TLSVersion.TLSv1_2)
            verify_tls(entry, ssl.TLSVersion.TLSv1_2, retry=True, single_origin=True)
            verify_tls(entry, ssl.TLSVersion.TLSv1_3, retry=True, single_origin=True)
            verify_tcp(entry)
            print("same VLESS node plaintext HTTP echo OK")
            verify_udp(entry)
            verify_xudp(entry)
            tunneled_http3(entry)
            print('VLESS tunneled HTTP/3 ok')
        verify_account(entry, config)
        print('REALITY/Vision TCP and UDP echo with per-user vision-seed ok')


if __name__ == '__main__':
    many_nodes()
    udp_stats()
    native_shadowsocks()
    native_hy2()
    vision()
