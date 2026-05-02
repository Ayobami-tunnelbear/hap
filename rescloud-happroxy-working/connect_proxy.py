#!/usr/bin/env python3

import socket
import threading
import base64
import struct
import select

LISTEN_PROXY  = ("127.0.0.1", 8445)
LISTEN_DIRECT = ("127.0.0.1", 8446)
UPSTREAM_HOST = "proxy-us.cravenet.com"
UPSTREAM_PORT = 7070
PASSWORD      = "d4c3b2a1-0f9e-8d7c-6b5a-4e3d2c1b0a9f"

# PROXY protocol v2 signature
PROXY_V2_SIG = b'\r\n\r\n\x00\r\nQUIT\n'

def parse_proxy_v2(sock):
    """Read PROXY protocol v2 header, return (src_ip, dst_ip, remaining_data)."""
    try:
        # Read first 16 bytes (fixed header)
        header = b""
        while len(header) < 16:
            chunk = sock.recv(16 - len(header))
            if not chunk:
                return None, None, b""
            header += chunk

        if header[:12] != PROXY_V2_SIG:
            # Not PROXY v2, return data as-is
            return None, None, header

        ver_cmd  = header[12]
        fam      = header[13]
        length   = struct.unpack("!H", header[14:16])[0]

        # Read address data
        addr_data = b""
        while len(addr_data) < length:
            chunk = sock.recv(length - len(addr_data))
            if not chunk:
                break
            addr_data += chunk

        # TCP over IPv4 (0x11)
        if fam == 0x11 and len(addr_data) >= 12:
            src_ip  = socket.inet_ntoa(addr_data[0:4])
            dst_ip  = socket.inet_ntoa(addr_data[4:8])
            return src_ip, dst_ip, b""

        return None, None, b""

    except Exception as e:
        print(f"[!] PROXY v2 parse error: {e}", flush=True)
        return None, None, b""

def get_sni(data):
    try:
        if len(data) < 6: return None
        if data[0] != 0x16: return None
        if data[5] != 0x01: return None
        pos = 43
        if pos >= len(data): return None
        session_len = data[pos]
        pos += 1 + session_len
        if pos + 2 > len(data): return None
        cipher_len = struct.unpack("!H", data[pos:pos+2])[0]
        pos += 2 + cipher_len
        if pos >= len(data): return None
        comp_len = data[pos]
        pos += 1 + comp_len
        if pos + 2 > len(data): return None
        ext_total = struct.unpack("!H", data[pos:pos+2])[0]
        pos += 2
        end = pos + ext_total
        while pos + 4 <= end and pos + 4 <= len(data):
            ext_type = struct.unpack("!H", data[pos:pos+2])[0]
            ext_len  = struct.unpack("!H", data[pos+2:pos+4])[0]
            if ext_type == 0 and pos + 9 <= len(data):
                sni_len = struct.unpack("!H", data[pos+7:pos+9])[0]
                return data[pos+9:pos+9+sni_len].decode()
            pos += 4 + ext_len
    except Exception as e:
        print(f"[!] SNI parse error: {e}", flush=True)
    return None

def read_hello(sock):
    data = b""
    try:
        while len(data) < 5:
            chunk = sock.recv(4096)
            if not chunk: return data
            data += chunk
        record_len = struct.unpack("!H", data[3:5])[0]
        while len(data) < 5 + record_len:
            chunk = sock.recv(4096)
            if not chunk: break
            data += chunk
    except Exception as e:
        print(f"[!] read_hello error: {e}", flush=True)
    return data

def bidirectional_tunnel(sock1, sock2):
    sock1.setblocking(False)
    sock2.setblocking(False)
    try:
        while True:
            readable, _, exceptional = select.select(
                [sock1, sock2], [], [sock1, sock2], 60
            )
            if exceptional: break
            if not readable: continue
            for s in readable:
                dst = sock2 if s is sock1 else sock1
                try:
                    data = s.recv(4096)
                    if not data: return
                    dst.sendall(data)
                except:
                    return
    finally:
        try: sock1.close()
        except: pass
        try: sock2.close()
        except: pass

def handle_proxied(client_sock, client_addr):
    src_ip, dst_ip, extra = parse_proxy_v2(client_sock)
    real_src = src_ip or client_addr[0]

    data = extra + read_hello(client_sock)
    sni  = get_sni(data)

    if not sni:
        if dst_ip:
            sni = dst_ip
            print(f"[proxy] No SNI, using dst IP: {dst_ip}", flush=True)
        else:
            print(f"[!] No SNI and no dst, dropping", flush=True)
            client_sock.close()
            return

    print(f"[proxy] {real_src} -> {sni}:443", flush=True)

    safe_ip  = real_src.replace(".", "-")
    username = f"pool-nflx_us-session-{safe_ip}"
    creds    = base64.b64encode(f"{username}:{PASSWORD}".encode()).decode()

    try:
        upstream = socket.create_connection((UPSTREAM_HOST, UPSTREAM_PORT), timeout=10)
    except Exception as e:
        print(f"[!] Upstream connect failed: {e}", flush=True)
        client_sock.close()
        return

    connect_req = (
        f"CONNECT {sni}:443 HTTP/1.1\r\n"
        f"Host: {sni}:443\r\n"
        f"Proxy-Authorization: Basic {creds}\r\n"
        f"Connection: keep-alive\r\n\r\n"
    )
    upstream.sendall(connect_req.encode())

    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = upstream.recv(4096)
        if not chunk: break
        resp += chunk

    if b"200" not in resp:
        print(f"[!] Proxy rejected CONNECT for {sni}: {resp[:100]}", flush=True)
        client_sock.close()
        upstream.close()
        return

    print(f"[proxy] Tunnel established: {sni}", flush=True)
    upstream.sendall(data)
    bidirectional_tunnel(client_sock, upstream)

def handle_direct(client_sock, client_addr):
    src_ip, dst_ip, extra = parse_proxy_v2(client_sock)
    real_src = src_ip or client_addr[0]

    data = extra + read_hello(client_sock)
    sni  = get_sni(data)

    if not sni:
        if dst_ip:
            sni = dst_ip
            print(f"[direct] No SNI, using dst IP: {dst_ip}", flush=True)
        else:
            print(f"[!] No SNI and no dst, dropping", flush=True)
            client_sock.close()
            return

    print(f"[direct] {real_src} -> {sni}:443", flush=True)

    try:
        upstream = socket.create_connection((sni, 443), timeout=10)
    except Exception as e:
        print(f"[!] Direct connect to {sni} failed: {e}", flush=True)
        client_sock.close()
        return

    print(f"[direct] Connected: {sni}", flush=True)
    upstream.sendall(data)
    bidirectional_tunnel(client_sock, upstream)

def serve(listen_addr, handler):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(listen_addr)
    server.listen(500)
    print(f"[*] Listening on {listen_addr[0]}:{listen_addr[1]}", flush=True)
    while True:
        client_sock, client_addr = server.accept()
        t = threading.Thread(
            target=handler, args=(client_sock, client_addr), daemon=True
        )
        t.start()

def main():
    t1 = threading.Thread(target=serve, args=(LISTEN_PROXY,  handle_proxied), daemon=True)
    t2 = threading.Thread(target=serve, args=(LISTEN_DIRECT, handle_direct),  daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

if __name__ == "__main__":
    main()
