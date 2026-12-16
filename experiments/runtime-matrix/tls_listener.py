"""Isolated test TLS endpoint in front of a loopback broker."""
import asyncio
import ssl
import sys
from pathlib import Path


async def serve(port):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain('/tmp/server.crt', '/tmp/server.key')

    async def pump(reader, writer):
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()

    async def accept(reader, writer):
        upstream, output = await asyncio.open_connection('127.0.0.1', port)
        await asyncio.gather(pump(reader, output), pump(upstream, writer),
                             return_exceptions=True)

    server = await asyncio.start_server(accept, '127.0.0.1', port + 1, ssl=context)
    Path('/tmp/tls-ready').touch()
    await server.serve_forever()


asyncio.run(serve(int(sys.argv[1])))
