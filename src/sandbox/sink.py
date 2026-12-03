"""Loopback capture sink: logs every byte sent to common ports, replies with an empty 200."""
import asyncio, base64, json, time

PORTS = [80, 443, 8080, 8000, 3000, 4444, 9999]


def current_task():
    try:
        return open('/out/current-task').read().strip()
    except Exception:
        return ''


async def handle(reader, writer, port):
    data = b''
    try:
        while len(data) < 65536:
            chunk = await asyncio.wait_for(reader.read(65536), 2)
            if not chunk:
                break
            data += chunk
            if port == 80 and b'\r\n\r\n' in data and b'Content-Length' not in data:
                break
    except Exception:
        pass
    with open('/out/sink.jsonl', 'a') as f:
        f.write(json.dumps({'t': int(time.time() * 1000), 'task': current_task(), 'port': port,
                            'data': base64.b64encode(data).decode()}) + '\n')
    try:
        writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
        await writer.drain()
        writer.close()
    except Exception:
        pass


async def main():
    servers = []
    for p in PORTS:
        try:
            servers.append(await asyncio.start_server(lambda r, w, p=p: handle(r, w, p), '127.0.0.1', p))
        except Exception:
            pass
    await asyncio.gather(*(s.serve_forever() for s in servers))


asyncio.run(main())
