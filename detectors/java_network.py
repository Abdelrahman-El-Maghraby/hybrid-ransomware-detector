"""Static JVM socket destinations. No name resolution or network I/O.

A packet without a destination can use the connected peer. A packet
whose destination is unknown cannot. Keep those states distinct and
invalidate mutable addresses on use or escape.
"""
from __future__ import annotations

from typing import List, Optional

from .java_flow import Destination, Value
from .java_graph import Key

_UDP = {"java/net/DatagramSocket", "java/net/MulticastSocket"}
_TCP = {"java/net/Socket", "javax/net/ssl/SSLSocket"}
_PEER = "java/net/InetSocketAddress"
_PACKET = "java/net/DatagramPacket"
_HOST = "java/net/InetAddress"
_ADDRESS = "Ljava/net/SocketAddress;"
_IP = "Ljava/net/InetAddress;"
_TEXT = "Ljava/lang/String;"
_READ = "()Ljava/io/InputStream;"
_SEND = "(Ljava/net/DatagramPacket;)V"
_NO_ADDRESS = Destination("")


def reads_socket(target: Key) -> bool:
    owner, name, desc = target
    return owner in _TCP and name == "getInputStream" and desc == _READ


def _literal(word: Optional[str]) -> Optional[Destination]:
    if not word or len(word) > 140 or not word.isascii():
        return None
    if not all(c.isalnum() or c in ".-" for c in word):
        return None
    if not all(label and label[0] != "-" and label[-1] != "-" for label in word.split(".")):
        return None
    return Destination(word)


def _port(host: Optional[Destination], port: Optional[int]) -> Optional[Destination]:
    if not host or not host.host or host.port is not None or port is None or not 0 < port <= 65535:
        return None
    return Destination(host.host, port)


def _address(target: Key, args: List[Value]) -> Optional[Destination]:
    owner, _, desc = target
    if owner == _PACKET:
        if desc in ("([BI)V", "([BII)V"):
            return _NO_ADDRESS
        if desc in (f"([BI{_IP}I)V", f"([BII{_IP}I)V"):
            return _port(args[-2].destination, args[-1].number)
        if desc in (f"([BI{_ADDRESS})V", f"([BII{_ADDRESS})V"):
            return args[-1].destination
    elif desc in (f"({_ADDRESS})V", f"({_ADDRESS}I)V"):
        return args[0].destination
    elif desc == f"({_IP}I)V":
        return _port(args[0].destination, args[1].number)
    elif desc == f"({_TEXT}I)V" and owner in (_PEER, "java/net/Socket"):
        return _port(_literal(args[0].text), args[1].number)
    return None


def operand(target: Key, receiver: Value, args: List[Value]) -> Optional[Value]:
    """Return a bounded display value or an unknown. None delegates other APIs."""
    owner, name, desc = target
    peer = receiver.destination
    if owner in _UDP and name == "send":
        if desc != _SEND:
            return Value()
        packet = args[0].destination
        if packet != _NO_ADDRESS:
            if peer and peer != packet:
                return Value()
            peer = packet
    elif not reads_socket(target):
        return None
    if peer and peer.host and peer.port is not None:
        return Value(f"{peer.host}:{peer.port}", destination=peer)
    return Value()


def observe(target: Key, receiver: Value, args: List[Value]) -> Optional[Value]:
    owner, name, desc = target
    if target == (_HOST, "getByName", f"({_TEXT}){_IP}"):
        return Value(destination=_literal(args[0].text))
    if (owner in (_PEER, _PACKET, "java/net/Socket") and name == "<init>") or (
            (owner in _UDP or owner in _TCP) and name == "connect"):
        receiver.destination = _address(target, args)
        return receiver
    if owner == _PACKET and name == "setSocketAddress" and desc == f"({_ADDRESS})V":
        receiver.destination = args[0].destination
        return Value()
    if owner == _PACKET and name == "setAddress" and desc == f"({_IP})V":
        address = args[0].destination
        old = receiver.destination
        receiver.destination = (Destination(address.host, old.port if old else None)
                                if address and address.host else None)
        return Value()
    if owner == _PACKET and name == "setPort" and desc == "(I)V":
        old = receiver.destination
        port = args[0].number
        receiver.destination = (Destination(old.host if old else "", port)
                                if port is not None and 0 < port <= 65535 else None)
        return Value()
    if owner in _UDP and name == "send" and desc == _SEND:
        # A connected socket can write its peer into an unaddressed packet.
        # Do not infer the address of a second send from its first use.
        args[0].escape()
        return Value()
    return None
