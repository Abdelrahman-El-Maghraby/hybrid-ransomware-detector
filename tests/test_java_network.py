"""Inert, non-loadable JVM endpoint and network source records. No sockets are opened."""
import json

import pytest

from detectors.java_report import explain
from tests.java_records import EXEC, TEXT, VALUE, Record, u2
from tests.test_java_arguments import RETURN, action, review

_NET = "java/net/"
_TCP = _NET + "Socket"
_UDP = _NET + "DatagramSocket"
_PACKET = _NET + "DatagramPacket"
_HOST = _NET + "InetAddress"
_PEER = _NET + "InetSocketAddress"
_ADDRESS = "Ljava/net/SocketAddress;"
_IP = "Ljava/net/InetAddress;"
_PORT = b"\x11" + u2(8042)
_RUNTIME = b"\x2a\x03\x32"
_READ = "()Ljava/io/InputStream;"


def instance(rec, owner, args=b"", signature=""):
    return b"\xbb" + rec.cls(owner) + b"\x59" + args + rec.call(owner, "<init>", f"({signature})V", 183)


def address(rec, fixed=True):
    host = rec.string("peer.invalid") if fixed else _RUNTIME
    return host + rec.call(_HOST, "getByName", f"({TEXT}){_IP}")


def packet(rec, route, port=_PORT):
    data = b"\x04\xbc\x08\x04"  # a single inert byte
    if route == "connected":
        return instance(rec, _PACKET, data, "[BI")
    if route == "socket address":
        peer = instance(rec, _PEER, rec.string("peer.invalid") + port, TEXT + "I")
        return instance(rec, _PACKET, data + peer, "[BI" + _ADDRESS)
    return instance(rec, _PACKET, data + address(rec, route == "explicit") + port, "[BI" + _IP + "I")


def send(rec, owner=_UDP):
    return rec.call(owner, "send", "(Ljava/net/DatagramPacket;)V", 182)


def connected(rec, owner=_UDP):
    return (instance(rec, owner) + b"\x59" + address(rec) + _PORT
            + rec.call(owner, "connect", f"({_IP}I)V", 182))


@pytest.mark.parametrize("owner", [_UDP, _NET + "MulticastSocket"])
@pytest.mark.parametrize("route", ["explicit", "socket address", "connected"])
def test_packet_and_connection_destinations_are_distinct_from_downloads(owner, route):
    rec = Record()
    sock = connected(rec, owner) if route == "connected" else instance(rec, owner)
    result = review(rec.main(sock + packet(rec, route) + send(rec, owner)))
    assert "download" not in result["arguments"] and not result["flows"]
    report = " ".join(explain(result, {}, False))
    fact = action(result, "network send")
    assert fact["resolved"] and fact["value"] == "peer.invalid:8042"
    assert "peer[.]invalid:8042" in report and "peer.invalid" not in report


@pytest.mark.parametrize("cause", ["field", "dynamic", "invalid port", "changed address", "unknown call",
                                   "disconnected", "missing peer", "conflict", "reused packet"])
def test_unknown_or_mutated_packet_does_not_inherit_a_literal_destination(cause):
    rec = Record()
    sock = connected(rec)
    body = packet(rec, "connected")
    if cause == "dynamic":
        body = packet(rec, "dynamic")
    elif cause == "field":
        body = b"\xb2" + rec.member(rec.name, "message", "Ljava/net/DatagramPacket;", 9)
    elif cause == "invalid port":
        body = packet(rec, "explicit", b"\x02")
    elif cause == "changed address":
        body += b"\x59" + address(rec, False) + rec.call(_PACKET, "setAddress", f"({_IP})V", 182)
    elif cause == "unknown call":
        body += b"\x59" + rec.call("outside/Unknown", "configure", f"({VALUE})V")
    elif cause == "disconnected":
        sock += b"\x59" + rec.call(_UDP, "disconnect", "()V", 182)
    elif cause == "missing peer":
        sock = instance(rec, _UDP)
    elif cause == "conflict":
        body = packet(rec, "explicit", b"\x04")
    else:
        # A sent packet is mutable and may have acquired a destination.
        sock += b"\x59" + body + b"\x59\x4c" + send(rec)
        sock += b"\x59" + rec.call(_UDP, "disconnect", "()V", 182)
        body = b"\x2b"
    result = review(rec.main(sock + body + send(rec)))
    assert result["arguments"]["network send"]["unknown"] == 1
    assert not result["simple"] and not result["flows"]
    if cause != "reused packet":
        assert "peer.invalid" not in json.dumps(result)


@pytest.mark.parametrize("route", ["host", "address", "connect", "runtime", "split"])
def test_socket_read_can_feed_a_file_without_disclosing_its_name(route):
    rec = Record()
    host = rec.string("peer.invalid") if route != "runtime" else _RUNTIME
    if route == "address":
        sock = instance(rec, _TCP, address(rec) + _PORT, _IP + "I")
    elif route == "connect":
        peer = instance(rec, _PEER, address(rec) + _PORT, _IP + "I")
        sock = instance(rec, _TCP) + b"\x59" + peer + rec.call(_TCP, "connect", f"({_ADDRESS})V", 182)
    else:
        if route == "split":
            host = rec.string("peer.") + rec.string("invalid") + rec.call("java/lang/String", "concat",
                                                                          f"({TEXT}){TEXT}", 182)
        sock = instance(rec, _TCP, host + _PORT, TEXT + "I")
    stream = sock + rec.call(_TCP, "getInputStream", _READ, 182)
    write = rec.string("never.inert") + rec.call("java/nio/file/Files", "copy", f"({VALUE}{VALUE})V")
    use = rec.string("never.inert") + rec.call(*EXEC, RETURN) + b"\x57"
    result = review(rec.main(stream + write + use))
    assert [f["kind"] for f in result["flows"]] == ["download and launch"]
    entry = action(result, "download")
    assert entry["resolved"] == (route != "runtime")
    assert entry["value"] == (None if route == "runtime" else "peer.invalid:8042")
    assert not result["simple"]


@pytest.mark.parametrize("host", ["user:omit@peer.invalid", "peer.invalid/omit", "https://peer.invalid",
                                  "peer.invalid?omit", "peer.invalid\nomit", ""])
def test_invalid_host_is_not_reported_or_resolved(host):
    rec = Record()
    sock = instance(rec, _TCP, rec.string(host) + _PORT, TEXT + "I")
    result = review(rec.main(sock + rec.call(_TCP, "getInputStream", _READ, 182) + b"\x57"))
    assert not action(result, "download")["resolved"] and "omit" not in json.dumps(result)


@pytest.mark.parametrize("order", ["address first", "port first", "socket address", "offset and length"])
def test_packet_setters_and_array_length_have_their_own_operands(order):
    rec = Record()
    data = b"\x05\xbc\x08\x4c\x2b"
    if order == "offset and length":
        data += b"\x03\x2b\xbe" + address(rec) + _PORT
        body = instance(rec, _PACKET, data, "[BII" + _IP + "I")
    else:
        body = instance(rec, _PACKET, data + b"\x2b\xbe", "[BI")
        ip = b"\x59" + address(rec) + rec.call(_PACKET, "setAddress", f"({_IP})V", 182)
        port = b"\x59" + _PORT + rec.call(_PACKET, "setPort", "(I)V", 182)
        if order == "socket address":
            peer = instance(rec, _PEER, rec.string("peer.invalid") + _PORT, TEXT + "I")
            body += b"\x59" + peer + rec.call(_PACKET, "setSocketAddress", f"({_ADDRESS})V", 182)
        else:
            body += ip + port if order == "address first" else port + ip
    result = review(rec.main(instance(rec, _UDP) + body + send(rec)))
    assert action(result, "network send")["value"] == "peer.invalid:8042"


@pytest.mark.parametrize("change", ["address only", "port only", "other packet", "overwritten", "new port"])
def test_one_known_component_cannot_supply_another_peers_address(change):
    rec = Record()
    body = packet(rec, "explicit" if change in ("overwritten", "new port") else "connected")
    if change == "address only":
        body += b"\x59" + address(rec) + rec.call(_PACKET, "setAddress", f"({_IP})V", 182)
    elif change == "port only":
        body += b"\x59" + _PORT + rec.call(_PACKET, "setPort", "(I)V", 182)
    elif change == "other packet":
        body += packet(rec, "dynamic") + b"\x57" + b"\x59" + address(rec, False)
        body += rec.call(_PACKET, "setAddress", f"({_IP})V", 182)
    elif change == "overwritten":
        body += b"\x59" + _RUNTIME + rec.call(_PACKET, "setSocketAddress", f"({_ADDRESS})V", 182)
    else:
        body += b"\x59" + b"\x2a\xbe" + rec.call(_PACKET, "setPort", "(I)V", 182)
    assert not action(review(rec.main(connected(rec) + body + send(rec))), "network send")["resolved"]


def test_a_received_address_remains_unknown_after_a_literal_send():
    rec = Record()
    first = packet(rec, "explicit") + send(rec)
    second = packet(rec, "connected") + b"\x59" + _RUNTIME
    second += rec.call(_PACKET, "getAddress", f"(){_IP}", 182)
    second += rec.call(_PACKET, "setAddress", f"({_IP})V", 182) + send(rec)
    report = review(rec.main(instance(rec, _UDP) + b"\x59" + first + second))
    assert report["arguments"]["network send"] == {"constant": 1, "unknown": 1}
    assert "unknown" in " ".join(explain(report, {}, False)).lower()
