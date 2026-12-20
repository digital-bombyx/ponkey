"""Расшифровка/шифровка config.bin для ZTE RT-GM-5 (ZXHN F680 V6.0).

Формат: payload с офсета 79, AES-128-ECB по чанкам (12-байтный заголовок
chunk_size/dec_size/more, big-endian), расшифровывается сразу в XML (<DB>...).

Ключ = первые 16 hex-символов MD5(<часть серийника> + <MAC>) как ASCII-строка.
Для RT-GM-5 это последние 8 символов GPON SN + MAC байтами в обратном порядке.
Чтобы инструмент работал и на других F680, перебираем несколько вариантов ключа
и берём тот, после которого результат начинается с '<'.
"""

import hashlib
import struct
from typing import List, Tuple

try:  # pycryptodomex (рекомендуется) или pycryptodome
    from Cryptodome.Cipher import AES
except ImportError:  # pragma: no cover
    from Crypto.Cipher import AES

PAYLOAD_OFFSET = 79
CHUNK = 65536


def _clean_mac(mac: str) -> str:
    return mac.replace(":", "").replace("-", "").replace(" ", "").strip()


def key_candidates(gpon_sn: str, mac: str) -> List[bytes]:
    """Все разумные варианты ключа (RT-GM-5 — первый, дальше запасные для F680)."""
    sn = gpon_sn.strip()
    mac_hex = _clean_mac(mac).lower()
    mac_rev = bytes.fromhex(mac_hex)[::-1].hex() if len(mac_hex) == 12 else mac_hex

    serial_forms = [sn[-8:], sn]          # RT-GM-5: последние 8; generic F680: весь SN
    mac_forms = [mac_rev, mac_hex]        # обратный порядок MAC — основной

    out, seen = [], set()
    for s in serial_forms:
        for m in mac_forms:
            md5 = hashlib.md5((s + m).encode("utf-8")).hexdigest()
            key = md5[:16].encode("ascii")
            if key not in seen:
                seen.add(key)
                out.append(key)
    return out


def _cipher(key: bytes) -> "AES":
    return AES.new(key.ljust(16, b"\0")[:16], AES.MODE_ECB)


def _decrypt_with(raw: bytes, key: bytes) -> bytes:
    cipher = _cipher(key)
    data = raw[PAYLOAD_OFFSET:]
    out = b""
    pos = 0
    while pos + 12 <= len(data):
        chunk_size, dec_size, more = struct.unpack(">3I", data[pos:pos + 12])
        pos += 12
        if chunk_size == 0 or pos + chunk_size > len(data):
            break
        out += cipher.decrypt(data[pos:pos + chunk_size])[:dec_size]
        pos += chunk_size
        if more == 0:
            break
    return out


def decrypt(raw: bytes, gpon_sn: str, mac: str) -> Tuple[bytes, bytes]:
    """Возвращает (xml_bytes, использованный_ключ). Бросает ValueError при неудаче."""
    for key in key_candidates(gpon_sn, mac):
        res = _decrypt_with(raw, key)
        if res[:1] == b"<":
            return res, key
    raise ValueError(
        "Не удалось расшифровать. Проверь GPON_SN и MAC "
        "(или это не RT-GM-5 / ZXHN F680)."
    )


def encrypt(xml_bytes: bytes, gpon_sn: str, mac: str, header: bytes) -> bytes:
    """Шифрует XML обратно в config.bin. header — первые 79 байт оригинала."""
    key = key_candidates(gpon_sn, mac)[0]
    cipher = _cipher(key)
    payload = b""
    for off in range(0, len(xml_bytes), CHUNK):
        chunk = xml_bytes[off:off + CHUNK]
        dec_size = len(chunk)
        padded = chunk + b"\x00" * ((16 - len(chunk) % 16) % 16)
        enc = cipher.encrypt(padded)
        more = 1 if off + CHUNK < len(xml_bytes) else 0
        payload += struct.pack(">3I", len(enc), dec_size, more) + enc
    return header[:PAYLOAD_OFFSET] + payload
