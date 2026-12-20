#!/usr/bin/env python3
"""ponkey — CLI: выгрузка + расшифровка config.bin ZTE RT-GM-5 / ZXHN F680.

Примеры:
  py ponkey.py all          # логин → выгрузка → расшифровка → креды (всё из .env)
  py ponkey.py fetch        # только скачать config.bin с роутера
  py ponkey.py decrypt      # расшифровать локальный config.bin (нужны GPON_SN/MAC)
  py ponkey.py extract      # достать логины/пароли из config.bin или config.xml
  py ponkey.py probe        # диагностика страницы входа
"""

import argparse
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

from ponkey import crypto, extract
from ponkey.router import ZteError, ZteSession

load_dotenv()


def _cfg():
    return {
        "ip": os.getenv("ROUTER_IP", "192.168.1.1"),
        "user": os.getenv("ROUTER_USER", "admin"),
        "password": os.getenv("ROUTER_PASS", ""),
        "sn": os.getenv("GPON_SN", "").strip(),
        "mac": os.getenv("MAC", "").strip(),
        "out": Path(os.getenv("OUTPUT_DIR", "out")),
    }


def _save_creds(out: Path, xml: bytes):
    text = xml.decode("utf-8", errors="replace")
    report = extract.format_report(
        extract.parse_pppoe(text), extract.parse_web_users(text)
    )
    (out / "config.xml").write_bytes(xml)
    (out / "credentials.txt").write_text(report, encoding="utf-8")
    print(report)
    print(f"[+] Сохранено: {out/'config.xml'}, {out/'credentials.txt'}")


def cmd_fetch(c, args) -> bytes:
    if not c["password"]:
        sys.exit("[!] ROUTER_PASS пуст — впиши пароль от админки в .env")
    sess = ZteSession(c["ip"], c["user"], c["password"])
    print(f"[*] Логинюсь на {c['ip']} как {c['user']}…")
    sess.login()
    print("[+] Вход выполнен")
    raw = sess.download_config()
    c["out"].mkdir(parents=True, exist_ok=True)
    (c["out"] / "config.bin").write_bytes(raw)
    print(f"[+] config.bin выгружен ({len(raw)} байт) → {c['out']/'config.bin'}")
    if not c["sn"] or not c["mac"]:
        sn, mac = sess.device_info()
        c["sn"] = c["sn"] or (sn or "")
        c["mac"] = c["mac"] or (mac or "")
        if sn or mac:
            print(f"[+] Со страницы устройства: SN={sn} MAC={mac}")
    return raw


def _need_sn_mac(c):
    if not c["sn"] or not c["mac"]:
        sys.exit("[!] Нужны GPON_SN и MAC (в .env или удалось считать с роутера).")


def cmd_decrypt(c, args):
    path = Path(args.infile) if args.infile else c["out"] / "config.bin"
    raw = Path(path).read_bytes()
    _need_sn_mac(c)
    xml, key = crypto.decrypt(raw, c["sn"], c["mac"])
    print(f"[+] Расшифровано ключом {key.decode()} ({len(xml)} байт)")
    c["out"].mkdir(parents=True, exist_ok=True)
    _save_creds(c["out"], xml)


def cmd_extract(c, args):
    path = Path(args.infile) if args.infile else c["out"] / "config.bin"
    raw = Path(path).read_bytes()
    if raw[:1] == b"<":
        xml = raw
    else:
        _need_sn_mac(c)
        xml, _ = crypto.decrypt(raw, c["sn"], c["mac"])
    c["out"].mkdir(parents=True, exist_ok=True)
    _save_creds(c["out"], xml)


def cmd_dump(c, args):
    """Полный дамп: PPPoE, веб-учётки, Wi-Fi, Telnet, TR-069/ACS, FTP/Samba/DDNS."""
    path = Path(args.infile) if args.infile else c["out"] / "config.bin"
    raw = Path(path).read_bytes()
    if raw[:1] == b"<":
        xml = raw
    else:
        _need_sn_mac(c)
        xml, _ = crypto.decrypt(raw, c["sn"], c["mac"])
    report = extract.format_full(xml.decode("utf-8", errors="replace"))
    c["out"].mkdir(parents=True, exist_ok=True)
    (c["out"] / "config.xml").write_bytes(xml)
    (c["out"] / "dump.txt").write_text(report, encoding="utf-8")
    print(report)
    print(f"[+] Сохранено: {c['out']/'config.xml'}, {c['out']/'dump.txt'}")


def cmd_all(c, args):
    raw = cmd_fetch(c, args)
    _need_sn_mac(c)
    xml, key = crypto.decrypt(raw, c["sn"], c["mac"])
    print(f"[+] Расшифровано ключом {key.decode()}")
    report = extract.format_full(xml.decode("utf-8", errors="replace"))
    (c["out"] / "config.xml").write_bytes(xml)
    (c["out"] / "dump.txt").write_text(report, encoding="utf-8")
    print(report)
    print(f"[+] Сохранено: {c['out']/'config.bin'}, config.xml, dump.txt")


def cmd_probe(c, args):
    sess = ZteSession(c["ip"], c["user"], c["password"])
    print(sess.probe())


def main():
    p = argparse.ArgumentParser(description="ponkey — ZTE RT-GM-5 / F680 config extractor")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("all", help="логин → выгрузка → расшифровка → креды")
    sub.add_parser("fetch", help="скачать config.bin с роутера")
    d = sub.add_parser("decrypt", help="расшифровать config.bin → config.xml + креды")
    d.add_argument("infile", nargs="?", help="путь к config.bin")
    e = sub.add_parser("extract", help="достать креды из config.bin/config.xml")
    e.add_argument("infile", nargs="?", help="путь к config.bin или config.xml")
    du = sub.add_parser("dump", help="полный дамп всех секретов (Wi-Fi, Telnet, ACS…)")
    du.add_argument("infile", nargs="?", help="путь к config.bin или config.xml")
    sub.add_parser("probe", help="диагностика страницы входа")

    args = p.parse_args()
    c = _cfg()
    handlers = {
        "all": cmd_all, "fetch": lambda c, a: cmd_fetch(c, a),
        "decrypt": cmd_decrypt, "extract": cmd_extract, "dump": cmd_dump,
        "probe": cmd_probe,
    }
    try:
        handlers[args.cmd](c, args)
    except ZteError as e:
        sys.exit(f"[!] Ошибка роутера: {e}")
    except (ValueError, FileNotFoundError) as e:
        sys.exit(f"[!] {e}")


if __name__ == "__main__":
    main()
