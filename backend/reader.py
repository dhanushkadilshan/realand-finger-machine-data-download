"""Read attendance punches from a Realand ZD2F fingerprint terminal.

The terminal listens on TCP port 5005. This client tries the 55AA handshake
first and falls back to the SBXPC ("PP") handshake. It only reads logs and
enrolled names. Nothing on the machine is cleared or changed, aside from the
short disable/enable the SBXPC protocol expects around a log read.
"""

from __future__ import annotations

import datetime
import socket
import struct

CMD_PREFIX = b"\x50\x50"
PREFIX_55AA = b"\x55\xaa"
ACK_55AA = b"\x5a\xa5"
DATA_55AA = b"\xaa\x55"
BULK_55AA = b"\xa5\x5a"

FIXED_STATUS = bytes.fromhex("7919520000000000")
FIXED_COUNT = bytes.fromhex("7919070100000000")
FIXED_READ = bytes.fromhex("7919080100000000")

CMD_CONNECT = 0x01
CMD_EXIT = 0x02
CMD_ENABLEDEVICE = 0x03
CMD_DISABLEDEVICE = 0x04
CMD_ACK_OK = 0x05
CMD_ACK_ERROR = 0x06
CMD_ACK_DATA = 0x07
CMD_READALLGLOGDATA = 0x32
CMD_GETGLOGDATA = 0x34
CMD_READALLUSERID = 0x38
CMD_GETALLUSERID = 0x39
CMD_GETUSERNAME = 0x42

MAX_PACKETS = 20000

VERIFY_MODES = {
    0: "Fingerprint",
    1: "Fingerprint",
    2: "Password",
    3: "Card",
    4: "Fingerprint + Card",
    5: "Fingerprint + Password",
    6: "Card + Password",
    7: "Fingerprint + Card + Password",
    8: "Fingerprint + PIN",
    9: "PIN",
    15: "Fingerprint + ID",
    16: "ID Card",
    17: "IC Card",
    18: "Fingerprint + IC Card",
    30: "Face",
    31: "Face + Card",
    32: "Face + Password",
    51: "Fingerprint (In)",
    52: "Password (In)",
    53: "Card (In)",
    80: "Face (In)",
    101: "Fingerprint (Out)",
    102: "Password (Out)",
    103: "Card (Out)",
    130: "Face (Out)",
}

IN_OUT = {
    0: "Duty On",
    1: "Duty Off",
    2: "Overtime On",
    3: "Overtime Off",
    4: "Go In",
    5: "Go Out",
}


class DeviceError(Exception):
    """The machine could not be read. The message is safe to show in the UI."""


def make_sbxpc_packet(command: int, machine_no: int, data: bytes = b"") -> bytes:
    body = CMD_PREFIX + bytes([machine_no & 0xFF, command & 0xFF])
    body += struct.pack("<H", len(data)) + data
    return body + struct.pack("<H", sum(body) & 0xFFFF)


def make_anviz_packet(command: int, machine_no: int, fixed: bytes = FIXED_STATUS) -> bytes:
    body = PREFIX_55AA + struct.pack("<H", machine_no & 0xFFFF) + fixed + struct.pack("<H", command)
    return body + struct.pack("<H", sum(body) & 0xFFFF)


def parse_sbxpc(packet: bytes) -> tuple[int, int, bytes]:
    if len(packet) < 8 or packet[:2] != CMD_PREFIX:
        raise DeviceError("The machine returned a packet this app does not recognise.")
    machine_no = packet[2]
    command = packet[3]
    length = struct.unpack("<H", packet[4:6])[0]
    payload = packet[6 : 6 + length]
    return command, machine_no, payload


def describe_punch(verify_mode: int) -> tuple[str, str]:
    """Split the packed verify field into a method label and an in/out label."""
    method = verify_mode & 0xFF
    direction = (verify_mode >> 8) & 0xFF
    method_name = VERIFY_MODES.get(method, f"Mode {method}")
    direction_name = IN_OUT.get(direction, f"Status {direction}" if direction else "")
    return method_name, direction_name


def _stamp(year: int, month: int, day: int, hour: int, minute: int, second: int):
    if not (2000 <= year <= 2100):
        return None
    try:
        return datetime.datetime(year, month, day, hour, minute, second)
    except ValueError:
        return None


class DeviceSession:
    def __init__(self, ip: str, port: int, machine_no: int, password: int, timeout: float):
        self.ip = ip
        self.port = port
        self.machine_no = machine_no
        self.password = password
        self.timeout = timeout
        self._sock: socket.socket | None = None
        self._anviz = False

    def fetch(self) -> list[dict]:
        try:
            self._connect()
            if self._anviz:
                records = self._read_anviz_logs()
                names: dict[int, str] = {}
            else:
                self._set_enabled(False)
                try:
                    records = self._read_sbxpc_logs()
                    names = self._read_names()
                finally:
                    self._set_enabled(True)
        finally:
            self.close()

        punches = []
        for record in records:
            when = record["when"]
            if when is None:
                continue
            user_id = int(record["user_id"])
            punches.append(
                {
                    "user_id": user_id,
                    "name": names.get(user_id, ""),
                    "verify_mode": record["verify_mode"],
                    "in_out": record["in_out"],
                    "timestamp": when,
                }
            )
        punches.sort(key=lambda row: (row["timestamp"], row["user_id"]))
        return punches

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is None:
            return
        if not self._anviz:
            try:
                sock.sendall(make_sbxpc_packet(CMD_EXIT, self.machine_no))
            except OSError:
                pass
        try:
            sock.close()
        except OSError:
            pass

    def _connect(self) -> None:
        self._open()
        if self._banner_is_anviz() or self._anviz_hello():
            self._anviz = True
            self._drain()
            return
        self.close()
        self._anviz = False
        self._open()
        self._sbxpc_login()

    def _open(self) -> None:
        try:
            sock = socket.create_connection((self.ip, self.port), timeout=self.timeout)
        except TimeoutError as exc:
            raise DeviceError(
                f"Timed out connecting to {self.ip}:{self.port}. "
                "Check that the fingerprint machine is powered on and this PC can reach it."
            ) from exc
        except ConnectionRefusedError as exc:
            raise DeviceError(
                f"{self.ip}:{self.port} refused the connection. "
                "Confirm the IP and that the machine's TCP port is 5005, or the port you saved."
            ) from exc
        except OSError as exc:
            raise DeviceError(f"Could not reach {self.ip}:{self.port}. {exc}") from exc
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(self.timeout)
        self._sock = sock

    def _banner_is_anviz(self) -> bool:
        assert self._sock is not None
        self._sock.settimeout(0.5)
        try:
            banner = self._sock.recv(1024)
        except socket.timeout:
            banner = b""
        except OSError:
            banner = b""
        finally:
            self._sock.settimeout(self.timeout)
        return len(banner) >= 2 and banner[:2] in (ACK_55AA, DATA_55AA)

    def _anviz_hello(self) -> bool:
        assert self._sock is not None
        for command in (0, 1):
            try:
                self._sock.settimeout(2.0)
                self._sock.sendall(make_anviz_packet(command, self.machine_no))
                reply = self._recv_exact(8)
            except DeviceError:
                continue
            except OSError:
                return False
            finally:
                if self._sock is not None:
                    self._sock.settimeout(self.timeout)
            if len(reply) < 2 or reply[:2] not in (ACK_55AA, DATA_55AA):
                continue
            if reply[:2] == ACK_55AA and len(reply) >= 6:
                status = struct.unpack("<H", reply[4:6])[0]
                if status != 1:
                    raise DeviceError(
                        f"The machine at {self.ip} rejected the connection. "
                        "Check the machine number and communication password."
                    )
            return True
        return False

    def _sbxpc_login(self) -> None:
        try:
            command, _machine, _payload = self._send(make_sbxpc_packet(CMD_CONNECT, self.machine_no, b"\x00" * 4))
        except DeviceError as exc:
            raise DeviceError(
                f"Connected to {self.ip}:{self.port}, but the machine did not complete the handshake. "
                "Check the port (factory default is 5005), the machine number, and the communication password."
            ) from exc
        if command == CMD_ACK_ERROR:
            raise DeviceError(
                f"The machine at {self.ip} rejected the connection. "
                "Check the machine number and communication password."
            )
        if self.password:
            command, _machine, _payload = self._send(
                make_sbxpc_packet(CMD_CONNECT, self.machine_no, struct.pack("<I", self.password))
            )
            if command == CMD_ACK_ERROR:
                raise DeviceError(f"The machine at {self.ip} rejected communication password {self.password}.")

    def _set_enabled(self, enabled: bool) -> None:
        command = CMD_ENABLEDEVICE if enabled else CMD_DISABLEDEVICE
        try:
            self._send(make_sbxpc_packet(command, self.machine_no))
        except DeviceError:
            return

    def _read_sbxpc_logs(self) -> list[dict]:
        command, _machine, _payload = self._send(make_sbxpc_packet(CMD_READALLGLOGDATA, self.machine_no))
        if command == CMD_ACK_ERROR:
            raise DeviceError(f"The machine at {self.ip} refused the attendance download.")

        records: list[dict] = []
        for _packet_no in range(MAX_PACKETS):
            command, _machine, payload = self._send(make_sbxpc_packet(CMD_GETGLOGDATA, self.machine_no))
            if command != CMD_ACK_DATA or len(payload) < 12:
                break
            records.extend(_parse_sbxpc_records(payload))
        return records

    def _read_names(self) -> dict[int, str]:
        try:
            command, _machine, _payload = self._send(make_sbxpc_packet(CMD_READALLUSERID, self.machine_no))
        except DeviceError:
            return {}
        if command == CMD_ACK_ERROR:
            return {}

        enroll_numbers: list[int] = []
        seen: set[int] = set()
        for _packet_no in range(MAX_PACKETS):
            try:
                command, _machine, payload = self._send(make_sbxpc_packet(CMD_GETALLUSERID, self.machine_no))
            except DeviceError:
                break
            if command != CMD_ACK_DATA or len(payload) < 20:
                break
            offset = 0
            while offset + 20 <= len(payload):
                enroll_no = struct.unpack("<I", payload[offset : offset + 4])[0]
                offset += 20
                if enroll_no and enroll_no not in seen:
                    seen.add(enroll_no)
                    enroll_numbers.append(enroll_no)

        names: dict[int, str] = {}
        for enroll_no in enroll_numbers:
            try:
                command, _machine, payload = self._send(
                    make_sbxpc_packet(CMD_GETUSERNAME, self.machine_no, struct.pack("<I", enroll_no))
                )
            except DeviceError:
                break
            if command != CMD_ACK_DATA:
                continue
            name = payload.decode("utf-8", errors="replace").strip("\x00").strip()
            if name:
                names[enroll_no] = name
        return names

    def _read_anviz_logs(self) -> list[dict]:
        command, _machine, _payload = self._exchange_anviz(1, FIXED_STATUS)
        if command not in (CMD_ACK_OK, CMD_ACK_DATA):
            raise DeviceError(f"The machine at {self.ip} did not accept the attendance request.")

        raw = b""
        record_count = 0
        reported_empty = False
        for data_cmd in (6, 0):
            command, _machine, raw = self._exchange_anviz(data_cmd, FIXED_READ)
            if command != CMD_ACK_DATA:
                continue
            if BULK_55AA in raw[:8]:
                break
            record_count = _anviz_count(raw)
            if record_count <= 0:
                reported_empty = True
                continue
            for prep_cmd, prep_param in ((0, 0), (1, record_count)):
                fixed = FIXED_COUNT[:4] + struct.pack("<H", prep_param) + FIXED_COUNT[6:8]
                self._exchange_anviz(prep_cmd, fixed)
            self._send_anviz_ack(0)
            raw = self._collect_bulk()
            if BULK_55AA in raw:
                self._send_anviz_ack(record_count)
                self._drain(2.0)
                break
        else:
            if reported_empty:
                return []
            raise DeviceError(f"The machine at {self.ip} did not send its attendance log.")

        start = raw.find(BULK_55AA)
        blob = raw[start:] if start >= 0 else raw
        return _parse_anviz_records(blob)

    def _exchange_anviz(self, command: int, fixed: bytes) -> tuple[int, int, bytes]:
        assert self._sock is not None
        self._sock.sendall(make_anviz_packet(command, self.machine_no, fixed))
        return self._read_anviz()

    def _send_anviz_ack(self, status: int) -> None:
        assert self._sock is not None
        body = ACK_55AA + struct.pack("<HHH", self.machine_no & 0xFFFF, 1, status & 0xFFFF)
        self._sock.sendall(body + struct.pack("<H", sum(body) & 0xFFFF))

    def _collect_bulk(self) -> bytes:
        assert self._sock is not None
        blob = b""
        deadline = datetime.datetime.now().timestamp() + self.timeout
        while datetime.datetime.now().timestamp() < deadline:
            remaining = deadline - datetime.datetime.now().timestamp()
            try:
                self._sock.settimeout(min(0.5, remaining))
                chunk = self._sock.recv(4096)
            except socket.timeout:
                if BULK_55AA in blob:
                    break
                continue
            except OSError:
                break
            finally:
                if self._sock is not None:
                    self._sock.settimeout(self.timeout)
            if not chunk:
                break
            blob += chunk
            if BULK_55AA in blob:
                break
        return blob

    def _read_anviz(self) -> tuple[int, int, bytes]:
        assert self._sock is not None
        data = b""
        deadline = datetime.datetime.now().timestamp() + self.timeout
        while datetime.datetime.now().timestamp() < deadline:
            remaining = deadline - datetime.datetime.now().timestamp()
            wait = 0.3 if data else remaining
            try:
                self._sock.settimeout(min(wait, remaining))
                chunk = self._sock.recv(4096)
            except socket.timeout:
                if data:
                    break
                continue
            except OSError as exc:
                raise DeviceError(f"The connection to {self.ip} dropped while reading attendance.") from exc
            finally:
                if self._sock is not None:
                    self._sock.settimeout(self.timeout)
            if not chunk:
                break
            data += chunk
        if not data:
            raise DeviceError(f"The machine at {self.ip} closed the connection.")
        return _interpret_anviz(data)

    def _send(self, packet: bytes) -> tuple[int, int, bytes]:
        assert self._sock is not None
        try:
            self._sock.sendall(packet)
            header = self._recv_exact(8)
        except DeviceError:
            raise
        except OSError as exc:
            raise DeviceError(f"The connection to {self.ip} dropped during the download.") from exc
        if header[:2] != CMD_PREFIX:
            raise DeviceError("The machine returned a packet this app does not recognise.")
        length = struct.unpack("<H", header[4:6])[0]
        rest_len = max(0, 6 + length + 2 - 8)
        rest = self._recv_exact(rest_len) if rest_len else b""
        return parse_sbxpc(header + rest)

    def _recv_exact(self, size: int) -> bytes:
        assert self._sock is not None
        chunks = []
        remaining = size
        while remaining > 0:
            try:
                chunk = self._sock.recv(remaining)
            except socket.timeout as exc:
                raise DeviceError(f"Timed out waiting for data from {self.ip}.") from exc
            except OSError as exc:
                raise DeviceError(f"The connection to {self.ip} dropped during the download.") from exc
            if not chunk:
                raise DeviceError(f"The machine at {self.ip} closed the connection.")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _drain(self, wait: float = 0.3) -> None:
        if self._sock is None:
            return
        self._sock.settimeout(wait)
        try:
            while self._sock.recv(4096):
                continue
        except (OSError, socket.timeout):
            pass
        finally:
            if self._sock is not None:
                self._sock.settimeout(self.timeout)


def _parse_sbxpc_records(payload: bytes) -> list[dict]:
    record_size = 24 if len(payload) >= 24 and len(payload) % 24 == 0 else 20
    records = []
    offset = 0
    while offset + record_size <= len(payload):
        chunk = payload[offset + 4 : offset + 24] if record_size == 24 else payload[offset : offset + 20]
        if len(chunk) < 20:
            break
        user_id, verify_mode, year, month, day, hour, minute, second = struct.unpack("<IIHHHHHH", chunk[:20])
        method, direction = describe_punch(verify_mode)
        records.append(
            {
                "user_id": user_id,
                "verify_mode": method,
                "in_out": direction,
                "when": _stamp(year, month, day, hour, minute, second),
            }
        )
        offset += record_size
    return records


def _anviz_count(raw: bytes) -> int:
    if len(raw) < 4:
        return 0
    if raw[:2] == PREFIX_55AA and len(raw) >= 12:
        candidate = struct.unpack("<I", raw[6:10])[0]
        if 0 < candidate < 100000:
            return candidate
        return struct.unpack("<I", raw[8:12])[0]
    return struct.unpack("<I", raw[:4])[0]


def _interpret_anviz(data: bytes) -> tuple[int, int, bytes]:
    prefix = data[:2]
    if prefix == ACK_55AA and len(data) >= 8:
        machine_no = struct.unpack("<H", data[2:4])[0]
        status = struct.unpack("<H", data[4:6])[0]
        extra = data[8:]
        if extra:
            return CMD_ACK_DATA, machine_no, extra
        if status == 1:
            return CMD_ACK_OK, machine_no, b""
        return CMD_ACK_ERROR, machine_no, b""
    if prefix in (DATA_55AA, BULK_55AA) and len(data) >= 4:
        machine_no = struct.unpack("<H", data[2:4])[0]
        return CMD_ACK_DATA, machine_no, data
    raise DeviceError("The machine returned a packet this app does not recognise.")


def _parse_anviz_records(data: bytes) -> list[dict]:
    record_size = 12
    if len(data) < record_size:
        return []

    best_offset = 0
    best_score = -1
    for trial in range(min(24, len(data))):
        score = 0
        pos = trial
        while pos + record_size <= len(data):
            enroll = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
            if 1 <= enroll <= 100:
                score += 5
            elif 1 <= enroll <= 65000:
                score += 1
            pos += record_size
        if score > best_score:
            best_score = score
            best_offset = trial

    epoch = datetime.datetime(2000, 1, 1)
    records = []
    pos = best_offset
    while pos + record_size <= len(data):
        stamp, user_id, flags = struct.unpack("<III", data[pos : pos + record_size])
        pos += record_size
        if not (1 <= user_id <= 65000) or stamp < 365 * 24 * 3600:
            continue
        try:
            when = epoch + datetime.timedelta(seconds=stamp)
        except OverflowError:
            continue
        method, direction = describe_punch(flags & 0xFFFF)
        records.append(
            {
                "user_id": user_id,
                "verify_mode": method,
                "in_out": direction,
                "when": when,
            }
        )
    return records


def fetch_attendance(
    ip: str,
    port: int = 5005,
    machine_no: int = 1,
    password: int = 0,
    timeout: float = 20,
) -> list[dict]:
    """Connect to one terminal and return its stored punch logs."""
    session = DeviceSession(ip, port, machine_no, password, timeout)
    return session.fetch()
