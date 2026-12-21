#!/usr/bin/env python3
"""
End-to-end integration test suite for PawPrint macOS 27 native arm64 driver:
  1. Verifies every built Mach-O binary is native arm64 (zero x86_64 binaries).
  2. Verifies CUPS `popup` backend discovery & CUPS command cancellation + `abort_popup`.
  3. Runs a full mock Pharos Print Server:
     - Popup Server (TCP, GETPUBLICKEY -> SETSESSIONKEY -> INITNEWJOB -> GETNEXTDESCRIPTOR)
     - LPD Server (TCP, GetPublicKey -> receives encrypted header + AES-128-CBC stream)
     - Launches native `Popup.app` in headless auto-answer mode + native `popup` backend
     - Decrypts the full LPD stream (PUNotRsa -> AES-128-CBC ANSI X9.23 -> RC4 PopupBlock -> Job PS data)
     - Asserts byte-for-byte integrity of answers, metadata XML, StaticNotifyIP, and PostScript payload!
  4. Runs native `psnotifyd` + `Notify.app` and simulates a Pharos Print Server sending an
     RSA+AES encrypted `NotifyMessageBox` over PSCom TCP and verifies the encrypted reply!
"""

import getpass
import json
import os
import socket
import stat
import struct
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAGE = os.path.join(ROOT, "build", "stage")
POPUP_BACKEND_BIN = os.path.join(STAGE, "usr/libexec/cups/backend/popup")
POPUP_APP_BIN = os.path.join(STAGE, "Library/Application Support/Pharos/Popup.app/Contents/MacOS/Popup")
PSNOTIFYD_BIN = os.path.join(STAGE, "Library/Application Support/Pharos/Notify.app/Contents/MacOS/psnotifyd")
NOTIFY_APP_BIN = os.path.join(STAGE, "Library/Application Support/Pharos/Notify.app/Contents/MacOS/Notify")

PHAROS_AES_MASK = bytes.fromhex("e1f0a35034eb5886d64f306848766cc4")
PHAROS_RC4_KEY = bytes.fromhex("4295f2a7680511b4c37439e1d2665794")

# Deterministic 512-bit RSA keypair for mock Pharos Popup/LPD server
# p, q are prime; e = 65537; d = pow(e, -1, (p-1)*(q-1))
RSA_P = 0xD7C134AA264366862A18302575D1D787B09F075797DA89F57EC8C0FFA979136F
RSA_Q = 0xC90F0F57A6C73930D97B9F4D44914D15B69262AD5D5A621E69C6C26D8609A1DF
RSA_N = RSA_P * RSA_Q
RSA_E = 0x10001
RSA_D = pow(RSA_E, -1, (RSA_P - 1) * (RSA_Q - 1))
RSA_N_HEX = f"{RSA_N:X}"
if len(RSA_N_HEX) % 2:
    RSA_N_HEX = "0" + RSA_N_HEX
RSA_E_HEX = f"{RSA_E:X}"
if len(RSA_E_HEX) % 2:
    RSA_E_HEX = "0" + RSA_E_HEX


def rc4_crypt(data: bytes, key: bytes = PHAROS_RC4_KEY) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    x = y = 0
    for idx, b in enumerate(data):
        x = (x + 1) & 0xFF
        y = (y + s[x]) & 0xFF
        s[x], s[y] = s[y], s[x]
        out[idx] = b ^ s[(s[x] + s[y]) & 0xFF]
    return bytes(out)


def aes128_cbc_openssl(data: bytes, key16: bytes, decrypt: bool) -> bytes:
    """Use macOS system /usr/bin/openssl (LibreSSL) as independent reference AES-128-CBC oracle."""
    cmd = [
        "/usr/bin/openssl", "enc", "-aes-128-cbc",
        "-d" if decrypt else "-e",
        "-nopad",
        "-K", key16.hex(),
        "-iv", "00" * 16,
    ]
    res = subprocess.run(cmd, input=data, capture_output=True, check=True)
    return res.stdout


def pharos_aes_encrypt(plain: bytes, raw_key16: bytes) -> bytes:
    prep_key = bytes(a ^ b for a, b in zip(raw_key16, PHAROS_AES_MASK))
    pad_len = 16 - (len(plain) % 16)
    padded = plain + b"\x00" * (pad_len - 1) + bytes([pad_len])
    return aes128_cbc_openssl(padded, prep_key, decrypt=False)


def pharos_aes_decrypt(cipher: bytes, raw_key16: bytes) -> bytes:
    prep_key = bytes(a ^ b for a, b in zip(raw_key16, PHAROS_AES_MASK))
    padded = aes128_cbc_openssl(cipher, prep_key, decrypt=True)
    pad_len = padded[-1]
    assert 1 <= pad_len <= 16
    return padded[:-pad_len]


def not_rsa_decrypt_hex(hex_str: str) -> bytes:
    c = int(hex_str, 16)
    m = pow(c, RSA_D, RSA_N)
    raw = m.to_bytes((m.bit_length() + 7) // 8, "big")
    # Undo PUNotRsa paddedData: if leading 0x01 was prepended before 0x00 or 0x01
    if len(raw) >= 2 and raw[0] == 0x01 and raw[1] in (0x00, 0x01):
        raw = raw[1:]
    return raw


def check_architectures():
    print("1. Checking Mach-O architectures in staged payload...")
    mach_os = [
        os.path.join(STAGE, "usr/libexec/cups/backend/popup"),
        os.path.join(STAGE, "Library/Application Support/Pharos/Popup.app/Contents/MacOS/Popup"),
        os.path.join(STAGE, "Library/Application Support/Pharos/Notify.app/Contents/MacOS/Notify"),
        os.path.join(STAGE, "Library/Application Support/Pharos/Notify.app/Contents/MacOS/psnotifyd"),
        os.path.join(STAGE, "Library/Application Support/Pharos/PopupConfiguration.app/Contents/MacOS/PopupConfiguration"),
        os.path.join(STAGE, "Library/Application Support/Pharos/Utilities/Uninstaller.app/Contents/MacOS/Uninstaller"),
    ]
    for p in mach_os:
        out = subprocess.check_output(["lipo", "-info", p], text=True).strip()
        assert "arm64" in out and "x86_64" not in out, f"Unexpected arch for {p}: {out}"
        subprocess.run(["codesign", "--verify", "--strict", p], check=True)
    print(f"   [PASS] All {len(mach_os)} binaries are native arm64 & codesign-verified.")


def check_cups_discovery_and_filter():
    print("2. Checking CUPS popup discovery, command-job cancel, and abort_popup filter...")
    res = subprocess.run([POPUP_BACKEND_BIN], capture_output=True, text=True, check=True)
    assert res.stdout.strip() == 'network popup "Unknown" "Pharos Print Server"', f"Bad discovery: {res.stdout!r}"

    env = os.environ.copy()
    env["CONTENT_TYPE"] = "application/vnd.cups-command"
    res2 = subprocess.run(
        [POPUP_BACKEND_BIN, "1", "testuser", "cmd", "1", ""],
        env=env, capture_output=True, text=True
    )
    assert res2.returncode == 5, f"Expected exit 5, got {res2.returncode}"

    abort_filter = os.path.join(ROOT, "CUPS", "abort_popup")
    env2 = os.environ.copy()
    env2["DEVICE_URI"] = "popup://pawprtprodprt03.adcu.columbia.edu/PawPrint-Popup"
    res3 = subprocess.run(["/bin/sh", abort_filter, "1", "u", "t", "1", ""], env=env2)
    assert res3.returncode == 5, f"abort_popup expected 5, got {res3.returncode}"
    print("   [PASS] Discovery, command-job rejection, and abort_popup verified.")


def run_mock_popup_and_lpd_e2e(use_uid_discovery: bool = False):
    if use_uid_discovery:
        print("3b. Running end-to-end Popup + LPD test with per-UID socket discovery...")
    else:
        print("3. Running full end-to-end Popup + LPD encrypted print job test...")

    # Start mock Popup Server (PSPOPUP 1005)
    popup_srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    popup_srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    popup_srv_sock.bind(("127.0.0.1", 0))
    popup_port = popup_srv_sock.getsockname()[1]
    popup_srv_sock.listen(5)

    popup_log = []

    def recv_exact(conn, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError("short read")
            buf.extend(chunk)
        return bytes(buf)

    def handle_popup_server():
        conn, _ = popup_srv_sock.accept()
        session_key = None
        desc_sent = False
        try:
            while True:
                try:
                    hdr = recv_exact(conn, 19)
                except EOFError:
                    break
                assert hdr.startswith(b"PSPOPUP")
                parts = hdr.decode("latin1").split("\x0c")
                total_len = int(parts[1])
                body = recv_exact(conn, total_len - 19)
                if session_key is not None:
                    body = pharos_aes_decrypt(body, session_key)
                fields = body.decode("latin1").rstrip("\x0c").split("\x0c")
                verb = fields[0]
                popup_log.append(fields)

                if verb == "GETPUBLICKEY":
                    resp = ["GETPUBLICKEY", RSA_N_HEX, RSA_E_HEX]
                elif verb == "SETSESSIONKEY":
                    dec = not_rsa_decrypt_hex(fields[1])
                    assert len(dec) == 16, f"Expected 16-byte Popup session key, got {len(dec)}"
                    # Send ACK before switching to encrypted responses (matching Pharos server)
                    resp_plain = ("\x0c".join(["SETSESSIONKEY", "OK"]) + "\x0c").encode("latin1")
                    resp_hdr = f"PSPOPUP1005\x0c{19 + len(resp_plain):06d}\x0c".encode("latin1")
                    conn.sendall(resp_hdr + resp_plain)
                    session_key = dec
                    continue
                elif verb == "INITNEWJOB":
                    resp = ["INITNEWJOB", "TX9988", "1", "PAWPRT03", "", "0", "PawPrint"]
                elif verb == "GETNEXTDESCRIPTOR":
                    if not desc_sent:
                        desc_sent = True
                        resp = [
                            "GETNEXTDESCRIPTOR",
                            "Username",
                            "Enter Columbia UNI",
                            "Enter your UNI to release at PawPrint",
                            "String",
                            "32", "0", "0", "1", "", "", "0", ""
                        ]
                    else:
                        resp = ["GETNEXTDESCRIPTOR"]
                else:
                    resp = [verb]

                resp_body = ("\x0c".join(resp) + "\x0c").encode("latin1")
                if session_key is not None:
                    resp_body = pharos_aes_encrypt(resp_body, session_key)
                resp_hdr = f"PSPOPUP1005\x0c{19 + len(resp_body):06d}\x0c".encode("latin1")
                conn.sendall(resp_hdr + resp_body)
        finally:
            conn.close()
            popup_srv_sock.close()

    # Start mock LPD GetPublicKey Server
    lpd_srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lpd_srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lpd_srv_sock.bind(("127.0.0.1", 0))
    lpd_port = lpd_srv_sock.getsockname()[1]
    lpd_srv_sock.listen(5)

    def handle_lpd_server():
        conn, _ = lpd_srv_sock.accept()
        try:
            cmd = recv_exact(conn, 27)
            assert cmd == b"\x06printer user GetPublicKey\n", f"Bad LPD cmd: {cmd!r}"
            # Note: LPD GetPublicKey returns 0x01 <exponentHex> <modulusHex>\n
            reply = b"\x01" + f"{RSA_E_HEX} {RSA_N_HEX}\n".encode("ascii")
            conn.sendall(reply)
        finally:
            conn.close()
            lpd_srv_sock.close()

    t_pop = threading.Thread(target=handle_popup_server, daemon=True)
    t_lpd = threading.Thread(target=handle_lpd_server, daemon=True)
    t_pop.start()
    t_lpd.start()

    with tempfile.TemporaryDirectory() as tmpdir:
        popup_ipc_sock = (
            os.path.join(tmpdir, f"com.pharos.popup.{os.getuid()}.sock")
            if use_uid_discovery
            else os.path.join(tmpdir, "popup.sock")
        )
        captured_lpd_file = os.path.join(tmpdir, "captured_lpd.bin")
        captured_args_file = os.path.join(tmpdir, "captured_args.txt")
        fake_lpd_script = os.path.join(tmpdir, "fake_lpd.sh")
        job_ps_file = os.path.join(tmpdir, "sample.ps")

        sample_ps = b"%!PS-Adobe-3.0\n%%Title: Columbia PawPrint Native arm64 Test\nshowpage\n%%EOF\n"
        with open(job_ps_file, "wb") as f:
            f.write(sample_ps)

        with open(fake_lpd_script, "w") as f:
            f.write(
                f"#!/bin/sh\n"
                f"printf '%s\\n%s\\n' \"$0\" \"$DEVICE_URI\" > '{captured_args_file}'\n"
                f"cat > '{captured_lpd_file}'\n"
                f"exit 0\n"
            )
        os.chmod(fake_lpd_script, 0o755)

        # Launch native arm64 Popup.app in headless auto-answer mode
        popup_env = os.environ.copy()
        popup_env["PHAROS_POPUP_PORT"] = str(popup_port)
        popup_env["PHAROS_PSNOTIFYD_SOCKET"] = os.path.join(tmpdir, "nonexistent_notify.sock")
        popup_env.pop("PHAROS_POPUP_SOCKET", None)
        popup_cmd = [POPUP_APP_BIN]
        if use_uid_discovery:
            popup_env["PHAROS_POPUP_SOCKET_DIR"] = tmpdir
            popup_cmd.append("--stay-alive")
        else:
            popup_cmd.extend(["--socket", popup_ipc_sock])
        popup_cmd.extend(["--auto-answers", json.dumps({"Username": "yp2026"})])
        popup_proc = subprocess.Popen(
            popup_cmd,
            env=popup_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # Wait for Popup IPC socket to appear
        for _ in range(50):
            if os.path.exists(popup_ipc_sock):
                break
            time.sleep(0.05)
        assert os.path.exists(popup_ipc_sock), "Popup.app failed to create IPC socket"
        if use_uid_discovery:
            mode = stat.S_IMODE(os.lstat(popup_ipc_sock).st_mode)
            assert mode == 0o600, f"Expected per-UID socket mode 0600, got {oct(mode)}"

        try:
            backend_env = os.environ.copy()
            backend_env["DEVICE_URI"] = "popup://127.0.0.1/PawPrint-Popup"
            backend_env["PRINTER"] = "PawPrint-Printing"
            backend_env.pop("PHAROS_POPUP_SOCKET", None)
            backend_env.pop("PHAROS_POPUP_SOCKET_DIR", None)
            if use_uid_discovery:
                backend_env["PHAROS_POPUP_SOCKET_DIR"] = tmpdir
            else:
                backend_env["PHAROS_POPUP_SOCKET"] = popup_ipc_sock
            backend_env["PHAROS_LPD_PORT"] = str(lpd_port)
            backend_env["PHAROS_LPD_BACKEND"] = fake_lpd_script
            job_user = getpass.getuser() if use_uid_discovery else "yannipang"

            res = subprocess.run(
                [
                    POPUP_BACKEND_BIN,
                    "101", job_user, "Thesis.pdf", "2",
                    "com.apple.print.PrintSettings.PMTotalSidesImaged=6 com.apple.print.JobInfo.PMApplicationName=Safari",
                    job_ps_file,
                ],
                env=backend_env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            assert res.returncode == 0, f"popup backend exited {res.returncode}: {res.stderr}"
        finally:
            popup_proc.terminate()
            popup_proc.wait(timeout=5)

        t_pop.join(timeout=5)
        t_lpd.join(timeout=5)

        # Verify URI rewrite popup:// -> lpd:// (Note: /bin/sh sets $0 to script path; real Mach-O lpd receives argv[0]=lpd://...)
        with open(captured_args_file) as f:
            arg_lines = [l.strip() for l in f.readlines()]
        assert arg_lines[1] == "lpd://127.0.0.1/PawPrint-Popup", f"Bad DEVICE_URI: {arg_lines}"

        # Verify LPD encrypted stream:
        # 13-byte prefix + RSA_hex + ' ' + AES-128-CBC(popupBlock + sample_ps)
        with open(captured_lpd_file, "rb") as f:
            wire = f.read()

        expected_prefix = bytes.fromhex("c7c6c5c4c3c2c1c0") + b"00011"
        assert wire.startswith(expected_prefix), "Bad LPD encryption header prefix"
        sp_idx = wire.index(b" ", 13)
        enc_key_hex = wire[13:sp_idx].decode("ascii")
        dec_key_20 = not_rsa_decrypt_hex(enc_key_hex)
        assert len(dec_key_20) == 20 and dec_key_20[16:] == b"\x00\x00\x00\x00", (
            f"Expected 16-byte key + 4 zero bytes, got len={len(dec_key_20)}"
        )
        lpd_session_key = dec_key_20[:16]

        decrypted_stream = pharos_aes_decrypt(wire[sp_idx + 1:], lpd_session_key)

        # Verify 32-byte PopupBlock signature + RC4 payload + original PostScript job
        assert decrypted_stream[:8] == bytes.fromhex("c0c1c2c3c4c5c6c7")
        pb_len = int(decrypted_stream[8:15].decode("ascii"))
        assert decrypted_stream[16:20] == b"154\x00"
        sec23_len = int(decrypted_stream[20:25].decode("ascii"))
        sec4_len = int(decrypted_stream[26:31].decode("ascii"))
        assert sec23_len + sec4_len == pb_len

        rc4_plain = rc4_crypt(decrypted_stream[32:32 + pb_len])
        assert b"Username\x00yp2026\x00" in rc4_plain[:sec23_len]
        assert b"Thesis.pdf\x00" in rc4_plain[:sec23_len]
        assert b"StaticNotifyIP\x00127.0.0.1\x00" in rc4_plain[:sec23_len]
        xml_str = rc4_plain[sec23_len:].decode("latin1")
        assert "<ProcessExecutable>Safari</ProcessExecutable>" in xml_str
        assert "<AppTrackerPages>6</AppTrackerPages>" in xml_str
        assert "<AppTrackerCopies>2</AppTrackerCopies>" in xml_str

        recovered_ps = decrypted_stream[32 + pb_len:]
        assert recovered_ps == sample_ps, "PostScript payload mismatch after full decryption!"

    print("   [PASS] Full Popup TCP + LPD RSA/AES + RC4 PopupBlock + PS stream verified byte-for-byte!")


def run_psnotifyd_e2e():
    print("4. Running psnotifyd + Notify.app encrypted PSCom end-to-end test...")
    # Pick a free TCP port
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    notify_port = s.getsockname()[1]
    s.close()

    with tempfile.TemporaryDirectory() as tmpdir:
        daemon_sock = os.path.join(tmpdir, "psnotifyd.sock")
        agent_sock = os.path.join(tmpdir, "notify_agent.sock")

        d_env = os.environ.copy()
        d_env["PHAROS_PSNOTIFYD_SOCKET"] = daemon_sock
        d_env["PHAROS_NOTIFY_PORT"] = str(notify_port)
        psn_proc = subprocess.Popen([PSNOTIFYD_BIN], env=d_env)

        for _ in range(50):
            if os.path.exists(daemon_sock):
                break
            time.sleep(0.05)
        assert os.path.exists(daemon_sock), "psnotifyd did not create IPC socket"

        a_env = os.environ.copy()
        a_env["PHAROS_PSNOTIFYD_SOCKET"] = daemon_sock
        a_env["PHAROS_NOTIFY_AGENT_SOCKET"] = agent_sock
        a_env["PHAROS_NOTIFY_AUTO_REPLY"] = json.dumps({
            "Did Timeout": 0,
            "Dialog Result": 1,
            "Response Value": "Confirmed"
        })
        notify_proc = subprocess.Popen([NOTIFY_APP_BIN], env=a_env)
        time.sleep(0.4)

        try:
            def recv_exact(conn, n):
                buf = bytearray()
                while len(buf) < n:
                    ch = conn.recv(n - len(buf))
                    if not ch:
                        raise EOFError("short read")
                    buf.extend(ch)
                return bytes(buf)

            def read_pscom(conn, skey=None):
                hdr = recv_exact(conn, 13)
                assert hdr[:5] == b"PSCOM"
                tlen, pid = struct.unpack("<II", hdr[5:13])
                payload = recv_exact(conn, tlen - 13)
                if skey is not None:
                    # Derive PSCom per-packet AES key: (skey ^ (hdr[5..12] || 0..0)) ^ PHAROS_AES_MASK
                    k = bytearray(skey)
                    for i in range(8):
                        k[i] ^= hdr[5 + i]
                    for i in range(16):
                        k[i] ^= PHAROS_AES_MASK[i]
                    dec = aes128_cbc_openssl(payload, bytes(k), decrypt=True)
                    pad = dec[-1]
                    payload = dec[:-pad]
                return pid, payload

            def build_pscom(pid, body: bytes, skey=None):
                if skey is not None:
                    pad = 16 - (len(body) % 16)
                    tlen = 13 + len(body) + pad
                    hdr = b"PSCOM" + struct.pack("<II", tlen, pid)
                    k = bytearray(skey)
                    for i in range(8):
                        k[i] ^= hdr[5 + i]
                    for i in range(16):
                        k[i] ^= PHAROS_AES_MASK[i]
                    enc = aes128_cbc_openssl(body + bytes([pad]) * pad, bytes(k), decrypt=False)
                    return hdr + enc
                else:
                    return b"PSCOM" + struct.pack("<II", 13 + len(body), pid) + body

            def enc_str(val: str) -> bytes:
                b = val.encode("utf-8") + b"\x00"
                return bytes([0x0A]) + struct.pack("<I", len(b)) + b

            def enc_i32(val: int) -> bytes:
                return bytes([0x05]) + struct.pack("<i", val)

            def enc_u32(val: int) -> bytes:
                return bytes([0x06]) + struct.pack("<I", val)

            def enc_u16(val: int) -> bytes:
                return bytes([0x04]) + struct.pack("<H", val)

            def enc_bin(val: bytes) -> bytes:
                return bytes([0x0B]) + struct.pack("<I", len(val)) + val

            cli = socket.create_connection(("127.0.0.1", notify_port), timeout=5)
            # 1. Receive AUTHENTICATE
            _, auth_body = read_pscom(cli)
            pos = 0
            assert auth_body[pos] == 0x0A
            vlen = struct.unpack("<I", auth_body[pos+1:pos+5])[0]
            verb = auth_body[pos+5:pos+5+vlen-1].decode()
            assert verb == "AUTHENTICATE"
            pos += 5 + vlen

            # challenge (int32, obfuscated with RC4!)
            assert auth_body[pos] == (0x05 | 0x40)
            chal_bytes = rc4_crypt(auth_body[pos+1:pos+5])
            challenge = struct.unpack("<i", chal_bytes)[0]
            pos += 5

            # encSupported (int32)
            assert auth_body[pos] == 0x05
            pos += 5

            # pubExp (binary)
            assert auth_body[pos] == 0x0B
            elen = struct.unpack("<I", auth_body[pos+1:pos+5])[0]
            pub_e = int.from_bytes(auth_body[pos+5:pos+5+elen], "big")
            pos += 5 + elen

            # pubMod (binary)
            assert auth_body[pos] == 0x0B
            mlen = struct.unpack("<I", auth_body[pos+1:pos+5])[0]
            pub_n = int.from_bytes(auth_body[pos+5:pos+5+mlen], "big")

            # 2. Compute auth response + RSA-encrypt a 16-byte session key
            auth_val = (challenge * 0x6A830079 + 0x7FFF49E3) % 0x60002D3D
            skey = bytes(range(0x10, 0x20))
            enc_skey_int = pow(int.from_bytes(skey, "big"), pub_e, pub_n)
            enc_skey = enc_skey_int.to_bytes((pub_n.bit_length() + 7) // 8, "big")

            conn_body = enc_str("CONNECT") + enc_i32(auth_val) + enc_bin(enc_skey)
            cli.sendall(build_pscom(1, conn_body))

            # Expect encrypted CONNECT 'S' ack
            _, ack_body = read_pscom(cli, skey=skey)
            assert b"CONNECT\x00" in ack_body and ack_body.endswith(b"\x01S")

            # 3. Send encrypted NotifyMessageBox
            msg_body = (
                enc_str("NotifyMessageBox")
                + enc_str("Your job has been queued at Butler Library.")
                + enc_u32(0)  # MB_OK
                + enc_u16(1)  # Response Wanted
                + enc_u16(10) # Timeout
                + enc_u32(2)  # SessionID
            )
            cli.sendall(build_pscom(2, msg_body, skey=skey))

            # 4. Read encrypted NotifyMessageBox response
            pid, resp_body = read_pscom(cli, skey=skey)
            assert pid == 2
            assert b"NotifyMessageBox\x00" in resp_body
            assert b"\x01S\x04\x00\x00\x04\x01\x00" in resp_body
            cli.close()
        finally:
            notify_proc.terminate()
            psn_proc.terminate()
            notify_proc.wait(timeout=5)
            psn_proc.wait(timeout=5)

    print("   [PASS] psnotifyd + Notify.app RSA-1024/AES/RC4 PSCom handshake & notification verified!")


def check_ppds():
    print("5. Validating PawPrint 1200 DPI + Duplex PPDs with cupstestppd...")
    ppd_dir = os.path.join(STAGE, "Library/Printers/PPDs/Contents/Resources")
    for name in ("PawPrint.ppd", "PawPrint-Color.ppd"):
        p = os.path.join(ppd_dir, name)
        assert os.path.exists(p), f"Missing PPD: {p}"
        subprocess.run(["cupstestppd", p], check=True)
        with open(p) as f:
            txt = f.read()
        assert "*DefaultResolution: 1200dpi" in txt, f"{name} missing 1200dpi default"
        assert "*DefaultAPOptionalDuplexer: True" in txt, f"{name} missing APOptionalDuplexer=True"
        assert "*DefaultDuplex: DuplexNoTumble" in txt, f"{name} missing DuplexNoTumble default"
    print("   [PASS] Both PawPrint PPDs passed cupstestppd with 1200 dpi & 2-sided printing enabled!")


if __name__ == "__main__":
    check_architectures()
    check_cups_discovery_and_filter()
    run_mock_popup_and_lpd_e2e(use_uid_discovery=False)
    run_mock_popup_and_lpd_e2e(use_uid_discovery=True)
    run_psnotifyd_e2e()
    check_ppds()
    print("\nALL END-TO-END TESTS PASSED!")
