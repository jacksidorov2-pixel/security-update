#!/usr/bin/env python3
"""Exercise the built-in HTTPS listener with a temporary CA, separate routes and a real agent."""
import json
from http.client import BadStatusLine
import os
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ADMIN = 'a' * 64
INGEST = 'i' * 64

def available_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]

def openssl(*args):
    subprocess.run(['openssl', *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def call(base, path, token=None, body=None, status=200, context=None, method=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    req = urllib.request.Request(base + path, data=data, headers=headers,
                                 method=method or ('POST' if data is not None else 'GET'))
    try:
        with urllib.request.urlopen(req, timeout=5, context=context) as resp:
            assert resp.status == status
            content = resp.read()
            return json.loads(content) if 'application/json' in resp.headers.get('Content-Type', '') else content
    except urllib.error.HTTPError as err:
        assert err.code == status, (path, err.code, status, err.read())
        return None

with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    ca, ca_key = root/'ca.pem', root/'ca.key'
    cert, key, csr, ext = root/'server.pem', root/'server.key', root/'server.csr', root/'ext.cnf'
    openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=ISEC Test CA',
            '-addext','basicConstraints=critical,CA:TRUE',
            '-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',str(ca_key),'-out',str(ca))
    openssl('req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=localhost','-keyout',str(key),'-out',str(csr))
    ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n')
    openssl('x509','-req','-in',str(csr),'-CA',str(ca),'-CAkey',str(ca_key),'-CAcreateserial',
            '-days','1','-extfile',str(ext),'-out',str(cert))
    openssl('verify','-x509_strict','-purpose','sslserver','-verify_ip','127.0.0.1','-CAfile',str(ca),str(cert))
    key.chmod(0o600)
    # Reserve separate port numbers; both listeners are loopback in CI.
    local, external = available_port(), available_port()
    while external == local:
        external = available_port()
    env = dict(os.environ, ISEC_ADMIN_TOKEN=ADMIN, ISEC_VULN_SYNC='0',
               ISEC_LISTEN=f'127.0.0.1:{local}', ISEC_DB=str(root/'test.db'),
               ISEC_HTTPS_LISTEN=f'127.0.0.1:{external}',
               ISEC_TLS_CERT=str(cert), ISEC_TLS_KEY=str(key))
    http, https = f'http://127.0.0.1:{local}', f'https://127.0.0.1:{external}'
    context = ssl.create_default_context(cafile=str(ca))
    def tls(path, **kw):
        return call(https, path, context=context, **kw)
    # Partial TLS configuration must not silently expose plaintext on the TLS port.
    partial = dict(env)
    partial.pop('ISEC_TLS_KEY')
    assert subprocess.run(['target/debug/isec-server'], env=partial, timeout=10,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0
    p = subprocess.Popen(['target/debug/isec-server'], env=env, stdout=subprocess.DEVNULL)
    try:
        last_error = None
        for _ in range(60):
            try:
                assert tls('/healthz')['status'] == 'ok'
                break
            except OSError as e:
                last_error = e
                if p.poll() is not None:
                    raise AssertionError(f'Server exited with code {p.returncode}') from e
                time.sleep(.1)
        else:
            raise AssertionError(f'TLS listener did not start: {last_error}')
        assert b'0.4.1' in call(http, '/')
        for path in ['/', '/app.js', '/style.css', '/api/v1/admin/devices',
                     '/api/v1/admin/enrollment-keys', '/api/v1/admin/audit', '/api/v1/admin/devices/test/patches', '/api/v1/admin/vulnerability-feed', '/api/v1/admin/devices/test/releases']:
            tls(path, token=ADMIN, status=404)
        tls('/api/v1/admin/enrollment-keys', token=ADMIN, body={}, status=404)
        tls('/api/v1/ingest/findings', token=INGEST, body={}, status=404)
        try:
            call(https, '/healthz')  # default roots must not accept our private CA
        except urllib.error.URLError as e:
            assert isinstance(e.reason, ssl.SSLCertVerificationError), e
        else:
            raise AssertionError('untrusted certificate accepted')
        try:
            call(f'http://127.0.0.1:{external}', '/healthz')
        except BadStatusLine as e:
            # A TLS alert is a binary record, not an HTTP response.
            assert e.line.startswith('\x15\x03'), repr(e.line)
        except OSError:
            pass
        else:
            raise AssertionError('TLS socket accepted plaintext HTTP')
        if os.getuid() != 0:
            kp = '/api/v1/admin/enrollment-keys'
            bk = call(http, kp, ADMIN, {'label':'TLS pilot','ttl_minutes':60,'max_uses':1})
            keyfile = root/'enrollment.key'
            keyfile.write_text(bk['key'])
            keyfile.chmod(0o600)
            cfg = root/'agent.json'
            cmd = ['target/debug/isec-agent','enroll','--server',https,'--ca-certificate',str(ca),
                   '--config',str(cfg),'--key-file',str(keyfile)]
            subprocess.run(cmd, check=True, timeout=60)
            device = json.loads(cfg.read_text())
            assert device['server'] == https and not device['allow_local_http']
            ap = '/api/v1/agent/' + device['device_id']
            assert tls(ap+'/status', token=device['token'])['approval']=='pending'
            assert len(call(http, '/api/v1/admin/devices', ADMIN)['devices'])==1
            call(http, '/api/v1/admin/devices/'+device['device_id']+'/approve', ADMIN, {})
            assert tls(ap+'/status',token=device['token'])['approval']=='approved'
            tls(ap+'/poll', token=device['token'], body={})
            assert tls(ap+'/patches/pending',token=device['token']) is None
        print('PASS: native HTTPS, strict certificate validation, no plaintext, isolated admin routes, TLS agent registration')
    finally:
        p.terminate()
        p.wait(timeout=10)
