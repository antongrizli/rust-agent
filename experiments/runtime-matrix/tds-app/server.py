"""A minimal loopback TDS peer for the real tiberius client."""
import socket
import struct
from pathlib import Path


def receive(stream, kind):
    data = b""
    while True:
        typ, status, size, _, _, _ = struct.unpack(">BBHHBB", stream.read(8))
        assert typ == kind and size >= 8
        data += stream.read(size - 8)
        if status & 1:
            return data


def send(sock, data):
    sock.sendall(struct.pack(">BBHHBB", 4, 1, len(data)+8, 0, 1, 0)+data)


def done(status=0):
    return struct.pack("<BHHQ", 0xfd, status, 0, 0)


with socket.create_server(("127.0.0.1",1433)) as listener:
    Path("/tmp/ready").touch()
    sock,_ = listener.accept()
    with sock, sock.makefile("rb") as stream:
        receive(stream,18)
        send(sock, bytes.fromhex("00000b00060100110001ff10000000000002"))
        receive(stream,16)
        send(sock,done())
        for kind in (1,3):
            assert receive(stream,kind)
            send(sock,done())
        receive(stream,1)
        message = "SECRET_error".encode("utf-16le")
        body = struct.pack("<IBBH",8134,1,16,len(message)//2)+message+bytes(6)
        send(sock,struct.pack("<BH",0xaa,len(body))+body+done(2))
