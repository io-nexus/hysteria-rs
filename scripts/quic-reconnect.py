"""Isolated download/reconnect lab: official Go client, Rust or Go server.

Python 3.11+, openssl, HYGO pointing to the official binary. No network
namespaces, public endpoints, system traffic shaping or existing credentials.
"""
import argparse
import asyncio
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile


LOCAL = ('127.0.0.1', 0)


def unused(kind):
    with socket.socket(type=kind) as sock:
        sock.bind(LOCAL)
        return sock.getsockname()


class Link(asyncio.DatagramProtocol):
    """Serialize downstream traffic, then add propagation delay each way."""
    def __init__(self, server, args):
        self.server, self.args = server, args
        self.loop = asyncio.get_running_loop()
        self.client = self.start = None
        self.available = 0
        self.downstream = self.large = self.loss = self.overflow = 0

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, src):
        now = self.loop.time()
        delivery = now
        dst = self.server
        if src == self.server:
            if not self.client:
                return
            self.downstream += 1
            dst = self.client
            args = self.args
            rate = args.mbps
            extra_delay = 0
            if self.start is not None:
                elapsed = now - self.start
                if elapsed < args.slow_seconds:
                    rate = args.slow_mbps
                drop_every = args.drop_every
                if elapsed >= args.step_after:
                    extra_delay = args.rtt_step_ms / 1000
                    if args.step_drop_every is not None:
                        drop_every = args.step_drop_every
                if len(data) > 700:
                    self.large += 1
                    if drop_every and self.large % drop_every == 0:
                        self.loss += 1
                        return
            if self.available - now > args.queue_ms / 1000:
                self.overflow += 1
                return
            self.available = max(now, self.available) + len(data) * 8 / (rate * 1e6)
            # Extra propagation delay must not consume the bottleneck queue.
            delivery = self.available + extra_delay
        elif self.client is None:
            self.client = src
        elif self.client != src:
            return
        self.loop.call_at(delivery + self.args.rtt_ms / 2000, self.deliver, data, dst)

    def deliver(self, data, dst):
        if not self.transport.is_closing():
            self.transport.sendto(data, dst)


@contextlib.asynccontextmanager
async def process(cmd, ready, label):
    child = await asyncio.create_subprocess_exec(
        *cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={**os.environ, 'NO_COLOR': '1'})
    started = asyncio.Event()

    async def drain():
        async for raw in child.stdout:
            if ready in raw:
                started.set()
            if b'hy2::perf' in raw:
                print(label, re.sub(r'\x1b\[[\d;]*m', '', raw.decode().strip()), file=sys.stderr)
        started.set()

    logs = asyncio.create_task(drain())
    try:
        await asyncio.wait_for(started.wait(), 15)
        if logs.done():
            raise RuntimeError(f'{label}: process exited before ready: {ready.decode()}')
        yield
    finally:
        if child.returncode is None:
            child.terminate()
        try:
            await asyncio.wait_for(child.wait(), 3)
        except TimeoutError:
            child.kill()
            await child.wait()
        await logs


async def download(forward, target, link, data, digest):
    reader, writer = await asyncio.open_connection(*forward)
    try:
        writer.write(b'G')
        loop = asyncio.get_running_loop()
        peer, _ = await loop.sock_accept(target)
        with peer:
            if await loop.sock_recv(peer, 1) != b'G':
                raise RuntimeError('bad request')
            begin = loop.time()
            if link.start is None:
                link.start = begin
            # Drain concurrently: the download may exceed the combined TCP,
            # QUIC and asyncio receive buffers on either implementation.
            async def send():
                await loop.sock_sendall(peer, data)
                peer.shutdown(socket.SHUT_WR)

            async with asyncio.TaskGroup() as group:
                group.create_task(send())
                received = await reader.readexactly(len(data))
            duration = loop.time() - begin
            if hashlib.sha256(received).digest() != digest or await reader.read(1):
                raise RuntimeError('bad download')
            return len(data) * 8 / duration / 1e6
    finally:
        writer.close()
        await writer.wait_closed()


async def trial(args, work, target, data, digest, variant, index):
    label = f'round={index} server={variant}'
    server = unused(socket.SOCK_DGRAM)
    forward = unused(socket.SOCK_STREAM)
    relay, link = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: Link(server, args), local_addr=LOCAL)
    with contextlib.closing(relay):
        auth = os.urandom(32).hex()
        cfg = work / 'server.yaml'
        cfg.write_text(json.dumps({
            'listen': '%s:%s' % server,
            'tls': {'cert': str(work / 'cert'), 'key': str(work / 'key'), 'sniGuard': 'strict'},
            'auth': {'type': 'password', 'password': auth},
            'acl': {'rules': [{'outbound': 'direct', 'match': 'cidr("127.0.0.1/32")'},
                              {'outbound': 'reject'}]},
        }))
        client = work / 'client.yaml'
        client.write_text(json.dumps({
            'server': '%s:%s' % relay.get_extra_info('sockname'), 'auth': auth,
            'tls': {'sni': 'localhost', 'ca': str(work / 'cert')},
            'tcpForwarding': [{'listen': '%s:%s' % forward, 'remote': '%s:%s' % target.getsockname()}],
        }))
        go = os.environ.get('HYGO', 'hysteria')
        if variant == 'go':
            cmd = [go, 'server', '-c', cfg, '--disable-update-check']
            ready = b'server up and running'
        else:
            cmd = [variant, '--log', args.log, 'server', 'compat', '-c', cfg]
            ready = b'serving Hysteria 2 on udp'
        async with process(cmd, ready, label), process(
                [go, 'client', '-c', client, '--disable-update-check'], b'TCP forwarding listening', label):
            await asyncio.sleep(args.idle)
            for stream in range(1, args.streams + 1):
                rate = await asyncio.wait_for(download(forward, target, link, data, digest), 120)
                print(f'{label} stream={stream} Mbps={rate:.3f} sha256=ok '
                      f'drops_total={link.loss} overflow_total={link.overflow} '
                      f'downstream_total={link.downstream}', flush=True)


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('servers', nargs='+', help='Rust CLI path(s), or go for the official server')
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--streams', type=int, default=2)
    parser.add_argument('--mib', type=int, default=16)
    parser.add_argument('--rtt-ms', type=float, default=240)
    parser.add_argument('--mbps', type=float, default=24)
    parser.add_argument('--slow-seconds', type=float, default=0)
    parser.add_argument('--slow-mbps', type=float, default=6)
    parser.add_argument('--queue-ms', type=float, default=100)
    parser.add_argument('--drop-every', type=int, default=0)
    parser.add_argument('--step-after', type=float, default=0,
                        help='seconds after first download starts, not after handshake')
    parser.add_argument('--rtt-step-ms', type=float, default=0,
                        help='increase downstream propagation delay at the step')
    parser.add_argument('--step-drop-every', type=int,
                        help='replace --drop-every at the step (0 disables scheduled loss)')
    parser.add_argument('--idle', type=float, default=0)
    parser.add_argument('--log', default='hy2::perf=debug')
    args = parser.parse_args()
    if (min(args.rounds, args.streams, args.mib, args.mbps, args.slow_mbps) <= 0 or
            min(args.rtt_ms, args.queue_ms, args.slow_seconds, args.drop_every, args.idle,
                args.step_after, args.rtt_step_ms, args.step_drop_every or 0) < 0):
        parser.error('invalid link or transfer parameters')
    data = os.urandom(args.mib << 20)
    digest = hashlib.sha256(data).digest()
    Path('temp').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir='temp') as directory, socket.socket() as target:
        target.bind(LOCAL)
        target.listen()
        target.setblocking(False)
        work = Path(directory).resolve()
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                        '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                        '-keyout', work / 'key', '-out', work / 'cert'], check=True, stderr=subprocess.DEVNULL)
        for i in range(args.rounds):
            offset = i % len(args.servers)
            for variant in args.servers[offset:] + args.servers[:offset]:
                await trial(args, work, target, data, digest, variant, i + 1)


if __name__ == '__main__':
    asyncio.run(main())
