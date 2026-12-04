# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Launch disposable test nodes in a loopback-only Linux network namespace."""
import base64
import http.client
import json
from pathlib import Path
import subprocess
import time


def verify_namespace():
    if {p.name for p in Path('/sys/class/net').iterdir()} != {'lo'}:
        # sysfs may reflect the parent mount namespace, so inspect the kernel network view.
        interfaces = [line.split(':')[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:]]
        if interfaces != ['lo']:
            raise RuntimeError('a private, loopback-only network namespace is required')
    assert subprocess.check_output(['ip', 'route']).strip() == b''
    assert subprocess.check_output(['ip', '-6', 'route', 'show', 'default']).strip() == b''


class RPCError(Exception):
    pass


def wait(check, timeout=180):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if result := check():
            return result
        time.sleep(0.1)
    raise TimeoutError('condition did not become true')


class Node:
    def __init__(self, binary, directory, port, regtest=False):
        verify_namespace()
        self.binary = str(binary.resolve(strict=True))
        self.directory = directory.resolve()
        self.directory.mkdir(mode=0o700)  # Only accept a new test directory.
        self.port = port
        self.regtest = regtest
        self.process = None
        self.cookie = self.directory / ('regtest/.cookie' if regtest else '.cookie')

    def start(self, *args, p2p=False):
        assert self.process is None
        options = [f'-datadir={self.directory}', '-server=1', '-noconnect', '-nodnsseed', '-nofixedseeds',
                   '-nodns', '-nolistenonion', '-nodiscover', '-nonatpmp', '-onlynet=ipv4',
                   f'-rpcport={self.port}', '-rpcbind=127.0.0.1', '-rpcallowip=127.0.0.1',
                   '-assumevalid=0', '-par=2', '-dbcache=128', '-nosettings']
        if self.regtest:
            options += ['-regtest', '-testactivationheight=blake2b@1', '-rdtsexpiry=1819756800']
        if p2p:
            options += ['-listen=1', f'-bind=127.0.0.1:{self.port + 1}', f'-port={self.port + 1}']
        else:
            options += ['-networkactive=0', '-listen=0', '-blocksonly']
        with (self.directory / 'console.log').open('ab') as log:
            self.process = subprocess.Popen([self.binary, *options, *args], stdout=log, stderr=subprocess.STDOUT)
        def ready():
            if self.process.poll() is not None:
                raise RuntimeError(f'{self.binary} exited, inspect {self.directory}/console.log')
            try:
                return self.call('getnetworkinfo')
            except (OSError, RPCError):
                return False
        info = wait(ready)
        assert info['networkactive'] == p2p and not self.call('getpeerinfo')

    def batch(self, method, params):
        if self.process is None or self.process.poll() is not None:
            raise RuntimeError('disposable child is not running')
        auth = base64.b64encode(self.cookie.read_bytes().strip()).decode()
        body = [{'id': i, 'method': method, 'params': args} for i, args in enumerate(params)]
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=120)
        try:
            conn.request('POST', '/', json.dumps(body), {'Authorization': 'Basic ' + auth})
            response = conn.getresponse()
            data = json.loads(response.read())
        finally:
            conn.close()
        if not isinstance(data, list):
            raise RPCError(str(data.get('error', response.status)))
        results = []
        for obj in sorted(data, key=lambda x: x['id']):
            if obj.get('error'):
                raise RPCError(str(obj['error']))
            results.append(obj['result'])
        assert len(results) == len(params)
        return results

    def call(self, method, *args):
        return self.batch(method, [args])[0]

    def close(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
            self.process.wait(timeout=120)
            self.process = None
