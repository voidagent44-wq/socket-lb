#!/usr/bin/env python3
"""Controlled local-user takeover probe for socket-lb v2 protocol.

Runs as a distinct unprivileged Linux user, connects to the abstract Unix
socket used by socket-lb's takeover server, performs the v2 handshake,
receives SCM_RIGHTS file descriptors, verifies the TCP listener is usable,
and optionally sends the v2 CONFIRMATION_MESSAGE.
"""

import argparse
import array
import json
import os
import socket
import struct
import sys
import threading
import time


def recv_with_fds(conn, maxfds=253):
    data, anc, flags, _addr = conn.recvmsg(
        4096, socket.CMSG_SPACE(maxfds * array.array("i").itemsize)
    )
    fds = []
    for level, ctype, cdata in anc:
        if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
            a = array.array("i")
            usable = len(cdata) - (len(cdata) % a.itemsize)
            a.frombytes(cdata[:usable])
            fds.extend(a.tolist())
    return data, fds, flags


def recv_version(conn):
    buf = b""
    while len(buf) < 5:
        data, fds, flags = recv_with_fds(conn)
        if not data:
            raise RuntimeError("EOF waiting for confirmed-version header")
        if fds:
            raise RuntimeError("unexpected fds in confirmed-version header")
        buf += data
    opcode = buf[0]
    plen = struct.unpack("!I", buf[1:5])[0]
    while len(buf) < 5 + plen:
        data, fds, flags = recv_with_fds(conn)
        if not data:
            raise RuntimeError("EOF waiting for confirmed-version payload")
        if fds:
            raise RuntimeError("unexpected fds in confirmed-version payload")
        buf += data
    if len(buf) != 5 + plen:
        raise RuntimeError(
            f"extra bytes after confirmed-version message: {len(buf)} vs {5 + plen}"
        )
    return opcode, plen, buf[5 : 5 + plen]


def recv_socket_batches(conn):
    batches = []
    all_fds = []
    while True:
        data, fds, flags = recv_with_fds(conn)
        if not data:
            raise RuntimeError("EOF waiting for socket payload batch")
        if flags & socket.MSG_CTRUNC:
            raise RuntimeError("MSG_CTRUNC while receiving socket payload")
        if len(data) % 6 != 0:
            raise RuntimeError(
                f"unexpected socket payload data length {len(data)}: {data.hex()}"
            )
        for off in range(0, len(data), 6):
            rec = data[off : off + 6]
            opcode = rec[0]
            plen = struct.unpack("!I", rec[1:5])[0]
            pkt = rec[5:6]
            if opcode != 3 or plen != 1:
                raise RuntimeError(f"unexpected socket payload header {rec.hex()}")
            batches.append(
                {
                    "pkt": pkt.decode("latin1"),
                    "pkt_hex": pkt.hex(),
                    "nfds": len(fds) if off == 0 else 0,
                }
            )
            if off == 0:
                all_fds.extend(fds)
        if batches and batches[-1]["pkt"] == ".":
            break
    return batches, all_fds


def inspect_fds(fds, expected_port):
    infos = []
    tcp_fd = None
    unix_fd = None
    for fd in fds:
        info = {"fd": fd, "proc_target": os.readlink(f"/proc/self/fd/{fd}")}
        for fam, famname in ((socket.AF_INET6, "inet6"), (socket.AF_UNIX, "unix")):
            try:
                s = socket.fromfd(fd, fam, socket.SOCK_STREAM)
            except OSError as exc:
                info[famname] = {"fromfd_error": str(exc)}
                continue
            try:
                s.settimeout(1.0)
                sn = s.getsockname()
                acc = s.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
                info[famname] = {
                    "getsockname": repr(sn),
                    "so_acceptconn": int(acc),
                }
                if (
                    fam == socket.AF_INET6
                    and isinstance(sn, tuple)
                    and len(sn) >= 2
                    and sn[1] == expected_port
                    and acc
                ):
                    info["role"] = "tcp_listener"
                    tcp_fd = fd
                if fam == socket.AF_UNIX and isinstance(sn, bytes):
                    info["role"] = "unix_takeover_listener"
                    unix_fd = fd
            except OSError as exc:
                info[famname] = {"error": str(exc)}
            finally:
                s.close()
        infos.append(info)
    return infos, tcp_fd, unix_fd


def sockaddr_in6_any(port):
    return (
        struct.pack("=H", socket.AF_INET6)
        + struct.pack("!H", port)
        + struct.pack("=I", 0)
        + socket.inet_pton(socket.AF_INET6, "::")
        + struct.pack("=I", 0)
    )


def accept_test(fd, port, result):
    srv = socket.fromfd(fd, socket.AF_INET6, socket.SOCK_STREAM)
    srv.settimeout(5.0)
    client_result = {}

    def client():
        try:
            c = socket.create_connection(("::1", port), timeout=5)
            c.sendall(b"HELLO_FROM_CLIENT\n")
            data = c.recv(1024)
            client_result["data"] = data.decode("latin1")
            c.close()
        except Exception as exc:  # noqa: BLE001
            client_result["error"] = repr(exc)

    th = threading.Thread(target=client)
    th.start()
    try:
        conn, peer = srv.accept()
        result["accept_peer"] = repr(peer)
        conn.settimeout(5.0)
        got = conn.recv(1024)
        result["accepted_data"] = got.decode("latin1")
        conn.sendall(b"ATTACKER_ECHO:" + got)
        conn.close()
        result["accept_succeeded"] = True
    except Exception as exc:  # noqa: BLE001
        result["accept_succeeded"] = False
        result["accept_error"] = repr(exc)
    finally:
        th.join(timeout=6)
        srv.close()
    result["client"] = client_result
    result["client_got_echo"] = client_result.get("data", "").startswith(
        "ATTACKER_ECHO:"
    )


def proc_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def read_proc_uids(pid):
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("Uid:"):
                    return [int(x) for x in line.split()[1:5]]
    except OSError as exc:
        return {"error": str(exc)}
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", required=True)
    ap.add_argument("--port", required=True, type=int)
    ap.add_argument("--old-pid", required=True, type=int)
    ap.add_argument("--confirm-mode", choices=["address", "empty", "none"], required=True)
    ap.add_argument("--result", required=True)
    args = ap.parse_args()

    result = {
        "uid": os.getuid(),
        "gid": os.getgid(),
        "euid": os.geteuid(),
        "egid": os.getegid(),
        "old_pid": args.old_pid,
        "old_proc_uids_before": read_proc_uids(args.old_pid),
        "expected_port": args.port,
        "abstract_path": "socket_lb_takeover_v2_" + args.path,
    }
    try:
        old_alive = proc_alive(args.old_pid)
        result["old_alive_before_connect"] = old_alive

        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(10.0)
        conn.connect(b"\0socket_lb_takeover_v2_" + args.path.encode())
        result["connected"] = True

        # v2 SUPPORTED_VERSIONS: opcode=1, length=1, versions=[2]
        versions_msg = bytes([1]) + struct.pack("!I", 1) + bytes([2])
        conn.sendall(versions_msg)
        result["sent_supported_versions_hex"] = versions_msg.hex()

        opcode, plen, payload = recv_version(conn)
        result["confirmed_version"] = {
            "opcode": opcode,
            "payload_len": plen,
            "payload_hex": payload.hex(),
            "version_byte": payload[0] if payload else None,
        }

        batches, fds = recv_socket_batches(conn)
        result["batches"] = batches
        result["received_fds"] = len(fds)
        result["fd_count"] = len(fds)

        infos, tcp_fd, unix_fd = inspect_fds(fds, args.port)
        result["fd_infos"] = infos
        result["tcp_listener_fd"] = tcp_fd
        result["tcp_listener_found"] = tcp_fd is not None
        result["unix_listener_fd"] = unix_fd
        result["unix_listener_found"] = unix_fd is not None
        result["old_alive_after_fd_receive"] = proc_alive(args.old_pid)

        if args.confirm_mode == "address":
            if tcp_fd is not None:
                accept_test(tcp_fd, args.port, result)
            else:
                result["accept_succeeded"] = False
                result["accept_error"] = "no tcp listener fd"
            time.sleep(0.5)

        result["old_alive_before_confirm"] = proc_alive(args.old_pid)

        if args.confirm_mode in ("address", "empty"):
            if args.confirm_mode == "address":
                addr = sockaddr_in6_any(args.port)
                payload = struct.pack("!I", len(addr)) + addr
            else:
                payload = b""
            confirm = bytes([4]) + struct.pack("!I", len(payload)) + payload
            conn.sendall(confirm)
            result["confirmation_sent"] = True
            result["confirmation_hex"] = confirm.hex()

            deadline = time.time() + 10.0
            while time.time() < deadline and proc_alive(args.old_pid):
                time.sleep(0.05)
            result["old_exited_after_confirm"] = not proc_alive(args.old_pid)
        else:
            result["confirmation_sent"] = False

        conn.close()
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass
    except Exception as exc:  # noqa: BLE001
        result["error"] = repr(exc)

    with open(args.result, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, sort_keys=True)
    print(json.dumps(result, indent=2, sort_keys=True))
    if "error" in result:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
