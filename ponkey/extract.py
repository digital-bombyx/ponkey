"""Извлечение логинов/паролей из расшифрованного config.xml (ZTE <DB> XML)."""

import html
import re
from typing import Dict, List

_LEVELS = {"1": "superadmin", "2": "admin", "3": "user"}


def _val(pattern: str, text: str) -> str:
    m = re.search(pattern, text)
    return html.unescape(m.group(1)) if m else ""


def _fields(row: str) -> Dict[str, str]:
    return dict(re.findall(r'<DM name="([^"]+)"\s+val="([^"]*)"', row))


def _table(xml: str, name: str) -> str:
    m = re.search(r'<Tbl name="%s".*?</Tbl>' % re.escape(name), xml, re.DOTALL)
    return m.group(0) if m else ""


def _rows(xml: str, name: str) -> List[Dict[str, str]]:
    body = _table(xml, name)
    return [_fields(r) for r in re.findall(r"<Row\b.*?</Row>", body, re.DOTALL)]


def parse_pppoe(xml: str) -> List[Dict[str, str]]:
    """PPPoE-подключения из таблицы WANCPPP (UserName/Password по строкам)."""
    out = []
    tbl = re.search(r'<Tbl name="WANCPPP".*?</Tbl>', xml, re.DOTALL)
    scope = tbl.group(0) if tbl else xml
    for row in re.findall(r"<Row\b.*?</Row>", scope, re.DOTALL):
        user = _val(r'name="UserName"\s+val="([^"]*)"', row)
        if not user:
            continue
        out.append({
            "view": _val(r'name="ViewName"\s+val="([^"]*)"', row),
            "username": user,
            "password": _val(r'name="Password"\s+val="([^"]*)"', row),
        })
    return out


def parse_web_users(xml: str) -> List[Dict[str, str]]:
    """Учётки веб-интерфейса (User/Pass/Level), включая скрытый superadmin."""
    users = re.findall(
        r'<DM name="User" val="([^"]+)"/>.*?'
        r'<DM name="Pass" val="([^"]+)"/>.*?'
        r'<DM name="Level" val="(\d+)"',
        xml, re.DOTALL,
    )
    return [
        {"login": u, "password": html.unescape(p), "role": _LEVELS.get(lvl, f"level{lvl}")}
        for u, p, lvl in users
    ]


def format_report(pppoe: List[Dict], web: List[Dict]) -> str:
    lines = ["==== PPPoE / WAN ===="]
    if pppoe:
        for c in pppoe:
            tag = f"  [{c['view']}] " if c["view"] else "  "
            lines.append(f"{tag}{c['username']} : {c['password']}")
    else:
        lines.append("  (не найдено)")

    lines.append("")
    lines.append("==== Веб-интерфейс ====")
    if web:
        for u in web:
            lines.append(f"  {u['role']:<10} {u['login']} : {u['password']}")
    else:
        lines.append("  (не найдено)")
    return "\n".join(lines) + "\n"


# ── полный дамп: Wi-Fi, Telnet, TR-069/ACS, FTP, Samba, DDNS ─────────

def parse_wifi(xml: str) -> List[Dict[str, str]]:
    """Wi-Fi сети: SSID + ключ, спарены по ViewName (WLANCfg + WLANPSK)."""
    cfg: Dict[str, Dict[str, str]] = {}
    for f in _rows(xml, "WLANCfg"):
        wlan = next((p for p in f.get("ViewName", "").split(".") if p.startswith("WLAN")), "")
        if wlan:
            cfg[wlan] = {
                "ssid": f.get("ESSID", ""),
                "enabled": f.get("Enable") == "1",
                "hidden": f.get("ESSIDHideEnable") == "1",
                "key": "",
            }
    for f in _rows(xml, "WLANPSK"):
        wlan = next((p for p in f.get("ViewName", "").split(".") if p.startswith("WLAN")), "")
        if wlan in cfg and f.get("KeyPassphrase"):
            cfg[wlan]["key"] = html.unescape(f["KeyPassphrase"])

    def _num(k):
        tail = k[4:]
        return int(tail) if tail.isdigit() else 0

    return [cfg[k] for k in sorted(cfg, key=_num)]


def parse_telnet(xml: str) -> Optional[Dict]:
    rows = _rows(xml, "TelnetCfg")
    if not rows:
        return None
    f = rows[0]
    return {
        "enabled": f.get("TS_Enable") == "1",
        "lan": f.get("Lan_Enable") == "1",
        "wan": f.get("Wan_Enable") == "1",
        "port": f.get("TS_Port", ""),
        "user": f.get("TS_UName", ""),
        "password": html.unescape(f.get("TS_UPwd", "")),
    }


def parse_acs(xml: str) -> Optional[Dict]:
    rows = _rows(xml, "MgtServer")
    if not rows:
        return None
    f = rows[0]
    return {
        "url": f.get("URL", ""),
        "user": f.get("UserName", ""),
        "password": html.unescape(f.get("Password", "")),
        "cr_user": f.get("ConnectionRequestUsername", ""),
        "cr_password": html.unescape(f.get("ConnectionRequestPassword", "")),
    }


def parse_services(xml: str) -> Dict:
    svc: Dict = {"ftp": [], "samba": None, "ddns": None}
    for f in _rows(xml, "FTPUser"):
        if f.get("Username") and f.get("Password"):
            svc["ftp"].append({
                "user": f["Username"],
                "password": html.unescape(f["Password"]),
                "path": f.get("Location", ""),
            })
    smb = _rows(xml, "SambaCfg")
    if smb and smb[0].get("UserName"):
        f = smb[0]
        svc["samba"] = {
            "user": f.get("UserName", ""),
            "password": html.unescape(f.get("PassWord", "")),
            "enabled": f.get("UserEnable") == "1",
        }
    for f in _rows(xml, "DDNSClient"):
        if f.get("Password"):
            svc["ddns"] = {
                "user": f.get("Username", ""),
                "password": html.unescape(f.get("Password", "")),
                "host": f.get("HostName", ""),
            }
            break
    return svc


def format_full(xml: str) -> str:
    out = [format_report(parse_pppoe(xml), parse_web_users(xml)).rstrip(), ""]

    wifi = parse_wifi(xml)
    out.append("==== Wi-Fi ====")
    if wifi:
        for w in wifi:
            if not w["key"] and not w["enabled"]:
                continue
            state = "вкл " if w["enabled"] else "выкл"
            hid = " (скрыт)" if w["hidden"] else ""
            out.append(f"  [{state}] {w['ssid']}{hid} : {w['key'] or '—'}")
    else:
        out.append("  (не найдено)")

    tel = parse_telnet(xml)
    out.append("")
    out.append("==== Telnet ====")
    if tel and tel["enabled"]:
        scopes = [x for x, on in (("LAN", tel["lan"]), ("WAN", tel["wan"])) if on]
        where = ",".join(scopes) if scopes else "мастер вкл, доступ LAN/WAN выкл"
        out.append(f"  включён ({where}), порт {tel['port']} — {tel['user']} : {tel['password']}")
    else:
        out.append("  выключен")

    acs = parse_acs(xml)
    out.append("")
    out.append("==== TR-069 / ACS (управление провайдера) ====")
    if acs and acs["url"]:
        out.append(f"  URL: {acs['url']}")
        out.append(f"  ACS-логин:  {acs['user']} : {acs['password']}")
        out.append(f"  ConnReq:    {acs['cr_user']} : {acs['cr_password']}")
    else:
        out.append("  (не найдено)")

    svc = parse_services(xml)
    out.append("")
    out.append("==== Сервисы ====")
    any_svc = False
    for ftp in svc["ftp"]:
        out.append(f"  FTP:   {ftp['user']} : {ftp['password']}  ({ftp['path']})")
        any_svc = True
    if svc["samba"]:
        s = svc["samba"]
        out.append(f"  Samba: {s['user']} : {s['password']}  ({'вкл' if s['enabled'] else 'выкл'})")
        any_svc = True
    if svc["ddns"]:
        d = svc["ddns"]
        out.append(f"  DDNS:  {d['user']} : {d['password']}  {d['host']}")
        any_svc = True
    if not any_svc:
        out.append("  (не найдено)")

    return "\n".join(out) + "\n"
