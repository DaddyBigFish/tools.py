#!/usr/bin/env python3
import asyncio, argparse, time, shutil, sys, os, ipaddress, socket

if sys.platform == 'win32':
    import ctypes; ctypes.cdll.msvcrt._setmaxstdio(8192)
else:
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(65535, hard) if hard != resource.RLIM_INFINITY else 65535, hard))
    except (ValueError, OSError):
        pass

def fmt(s):
    h, s = divmod(max(0, int(s)), 3600)
    m, s = divmod(s, 60)
    return f"{h}h{m:02d}m{s:02d}s" if h else f"{m}m{s:02d}s"

async def socks5_handshake(r, w, host, port, remote_dns):
    w.write(b'\x05\x01\x00'); await w.drain()
    if await r.readexactly(2) != b'\x05\x00': raise OSError('socks5 auth rejected')
    if remote_dns:
        h = host.encode(); atyp, addr = b'\x03', bytes([len(h)]) + h
    else:
        ip = ipaddress.ip_address(host)
        atyp, addr = (b'\x01', ip.packed) if ip.version == 4 else (b'\x04', ip.packed)
    w.write(b'\x05\x01\x00' + atyp + addr + port.to_bytes(2, 'big')); await w.drain()
    rep = await r.readexactly(4)
    if rep[1] != 0: raise OSError(f'socks5 connect failed: {rep[1]}')
    ln = {1: 4, 4: 16}.get(rep[3]); await r.readexactly((ln if ln else (await r.readexactly(1))[0]) + 2)
    return r, w

async def socks4_handshake(r, w, host, port):
    ip = ipaddress.ip_address(host)
    if ip.version != 4: raise OSError('socks4 requires an IPv4 address')
    w.write(b'\x04\x01' + port.to_bytes(2, 'big') + ip.packed + b'\x00'); await w.drain()
    rep = await r.readexactly(8)
    if rep[0] != 0 or rep[1] != 0x5A: raise OSError(f'socks4 connect failed: {rep[1]:#04x}')
    return r, w

async def handshake(scheme, r, w, host, port, remote_dns=False):
    if scheme == 'socks4': return await socks4_handshake(r, w, host, port)
    return await socks5_handshake(r, w, host, port, remote_dns)

async def dial(hops, host, port):
    # hops: [(scheme, host, port), ...] — each hop is CONNECTed through the previous tunnel,
    # mirroring proxychains strict_chain; the last hop is the exit proxy.
    r = w = None
    try:
        r, w = await asyncio.open_connection(hops[0][1], hops[0][2])
        for i in range(1, len(hops)):
            r, w = await handshake(hops[i - 1][0], r, w, hops[i][1], hops[i][2])
        scheme = hops[-1][0]
        r, w = await handshake(scheme, r, w, host, port, scheme == 'socks5h')
        return r, w
    except Exception:
        if w is not None: w.close()
        raise

async def probe(host, port, timeout, hops=None):
    w = None
    try:
        if hops:
            _, w = await asyncio.wait_for(dial(hops, host, port), timeout)
        else:
            _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        return port
    except Exception:
        return None
    finally:
        if w is not None: w.close()

def parse_ports(spec):
    source = spec
    # spec may be a file of ports/ranges: one per line (commas also fine),
    # blank lines and # comments ignored.
    if os.path.isfile(spec):
        try:
            with open(spec) as f:
                spec = ','.join(
                    line.split('#', 1)[0].strip()
                    for line in f
                    if line.split('#', 1)[0].strip()
                )
        except OSError as e:
            sys.exit(f'cannot read ports file {source!r}: {e}')
        if not spec:
            sys.exit(f'ports file {source!r} contains no ports')
    ports = set()
    try:
        for part in spec.split(','):
            part = part.strip()
            if not part:
                continue
            if '-' in part:
                a, b = map(int, part.split('-', 1))
                if a > b: raise ValueError
                ports.update(range(a, b + 1))
            else:
                ports.add(int(part))
    except ValueError:
        sys.exit(f'invalid port spec: {source!r} (use 22,443 or 1-1000 or 22,80,8000-8100, or a file of ports/ranges)')
    if not ports or min(ports) < 0 or max(ports) > 65535:
        sys.exit('ports must be within 0-65535')
    return sorted(ports)

async def run(args):
    port_list = parse_ports(args.range)
    try:
        hosts = [h for h in open(args.target).read().splitlines() if h.strip()]
    except Exception:
        hosts = [args.target]

    hops = None
    if args.proxy:
        from urllib.parse import urlparse
        hops = []
        for entry in args.proxy:
            for part in entry.split(','):
                u = urlparse(part.strip())
                if u.scheme not in ('socks4', 'socks5', 'socks5h') or not u.hostname or not u.port:
                    sys.exit('proxy must be socks4://host:port, socks5://host:port or socks5h://host:port (repeat --proxy or comma-separate to chain)')
                hops.append((u.scheme, u.hostname, u.port))
        if args.concurrency == 65535:
            args.timeout = 10.0 if len(hops) > 1 else 5.0
            args.concurrency = 50
        # intermediate hop names must be IPs inside the preceding tunnel's CONNECT
        for i in range(1, len(hops)):
            sch, h, p = hops[i]
            try:
                ipaddress.ip_address(h)
            except ValueError:
                infos = await asyncio.get_running_loop().getaddrinfo(h, p, type=socket.SOCK_STREAM)
                hops[i] = (sch, infos[0][4][0], p)

    # local-DNS exits (socks4/socks5) need IP literals; resolve names once up front.
    # socks5h defers DNS to the exit proxy (proxychains proxy_dns equivalent).
    pairs = []
    for h in hosts:
        if hops and hops[-1][0] != 'socks5h':
            try:
                ipaddress.ip_address(h)
                pairs.append((h, h))
                continue
            except ValueError:
                pass
            try:
                infos = await asyncio.get_running_loop().getaddrinfo(h, None, type=socket.SOCK_STREAM)
                pairs.append((h, infos[0][4][0]))
            except OSError:
                sys.stdout.write(f"{h}: cannot resolve locally (use a socks5h:// exit for remote DNS)\n")
        else:
            pairs.append((h, h))
    hosts = pairs

    total = len(port_list) * len(hosts)
    done, found_total, start = 0, 0, time.time()
    tty = sys.stdout.isatty()
    BAR_W = 25

    def status(host, idx):
        cols = shutil.get_terminal_size((80, 20)).columns
        elapsed = time.time() - start
        pct = int(done * 100 / total) if total else 100
        if done == 0: eta = "--"
        elif done >= total: eta = fmt(0)
        else: eta = fmt((total - done) / (done / elapsed))
        fill = pct * BAR_W // 100
        bar = "█" * fill + "░" * (BAR_W - fill)
        line = f"{host:<24} [{bar}] {pct:3d}%  {found_total} open  ETA {eta}  ({idx}/{len(hosts)})"
        if tty: sys.stdout.write("\x1b[2K\r" + line[: max(cols - 1, 10)])
        else: sys.stdout.write(line + "\n")
        sys.stdout.flush()

    def found(host, port):
        sys.stdout.write(("\x1b[2K\r" if tty else "") + f"{host}:{port} open\n")
        sys.stdout.flush()

    tick = 0.1 if tty else 5.0

    for idx, (host, target) in enumerate(hosts, 1):
        ports = iter(port_list)
        last = 0.0

        async def worker():
            nonlocal done, found_total, last
            for port in ports:
                if (result := await probe(target, port, args.timeout, hops)) is not None:
                    found_total += 1
                    found(host, result)
                done += 1
                if (now := time.time()) - last >= tick and done < total:
                    last = now
                    status(host, idx)

        status(host, idx)
        await asyncio.gather(*[asyncio.create_task(worker()) for _ in range(min(args.concurrency, len(port_list)))])
        if tty:
            sys.stdout.write("\x1b[2K\r")
            sys.stdout.flush()
        else:
            status(host, idx)

    sys.stdout.write(f"done: {found_total} open across {len(hosts)} host(s) in {fmt(time.time() - start)}\n")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("target")
    p.add_argument("range", nargs="?", default="0-65535", metavar="ports",
                   help="port list/ranges: 22,443 or 1-1000 or 22,80,8000-8100, "
                        "or a file containing ports/ranges (one per line, # comments)")
    p.add_argument("--timeout", type=float, default=15.0)
    p.add_argument("--concurrency", type=int, default=65535)
    p.add_argument("--proxy", action="append", metavar="socks4|socks5|socks5h://host:port",
                   help="repeat --proxy to chain hops in order (commas also accepted)")
    args = p.parse_args()
    asyncio.run(run(args))

if __name__ == "__main__":
    main()
