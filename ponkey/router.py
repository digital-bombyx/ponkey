"""Логин в веб-интерфейс ZTE RT-GM-5 / ZXHN F680 и выгрузка config.bin.

ВНИМАНИЕ: флоу авторизации и экспорта у ZTE зависит от прошивки. Реализован
типовой вариант (логин с SHA256(token+password), бэкап через GET).
Если на твоей прошивке иначе — поправь константы ENDPOINTS/поле формы ниже
или сними реальные запросы (DevTools → Network) и подгони.
Команда `probe` помогает это отладить.

config.bin начинается с сигнатуры b"\\x04\\x03\\x02\\x01".
"""

import base64
import hashlib
import os
import random
import re
from typing import Optional, Tuple

import requests

DEBUG = os.environ.get("PONKEY_DEBUG") == "1"
CONFIG_MAGIC = b"\x04\x03\x02\x01"

LOGIN_PATH = "/"
# страница экспорта конфигурации (Администрирование → Управление)
BACKUP_PAGE = "/getpage.gch?pid=1002&nextpage=manager_dev_config_t.gch"
CHECK_TOKEN_PATH = "/checkSessionToken.gch"
# страницы, где обычно виден GPON SN и MAC
INFO_PATHS = [
    "/getpage.gch?pid=1002&nextpage=status_device_info_t.gch",
    "/",
]


class ZteError(Exception):
    pass


class ZteSession:
    def __init__(self, ip: str, user: str, password: str, timeout: int = 15):
        self.base = f"http://{ip}".rstrip("/")
        self.user = user
        self.password = password
        self.timeout = timeout
        self.s = requests.Session()
        self.s.headers.update({"Referer": self.base + "/", "User-Agent": "ponkey"})

    # ── низкоуровневое ──────────────────────────────────────────────
    def _get(self, path: str, **kw):
        return self.s.get(self.base + path, timeout=self.timeout, **kw)

    def _post(self, path: str, data: dict, **kw):
        return self.s.post(self.base + path, data=data, timeout=self.timeout, **kw)

    @staticmethod
    def _hidden(html: str, name: str) -> Optional[str]:
        m = re.search(r'creatHiddenInput\(\s*["\']%s["\']\s*,\s*["\'](\d+)["\']' % name, html)
        return m.group(1) if m else None

    def _tokens(self) -> Tuple[str, Optional[str]]:
        html = self._get(LOGIN_PATH).text
        token = self._hidden(html, "Frm_Logintoken")
        check = self._hidden(html, "Frm_Loginchecktoken")
        if not token:
            raise ZteError(
                "не нашёл Frm_Logintoken на странице входа — "
                "возможно, другая прошивка (посмотри `probe`)"
            )
        return token, check

    # ── публичное ───────────────────────────────────────────────────
    def login(self) -> None:
        """Схема ZTE F680: Password = sha256(пароль + UserRandomNum)."""
        token, check = self._tokens()
        sid_before = self.s.cookies.get("SID")
        rnd = str(random.randint(10000000, 99999999))
        pw_hash = hashlib.sha256((self.password + rnd).encode()).hexdigest()
        data = {
            "action": "login",
            "Username": self.user,
            "Password": pw_hash,
            "Frm_Logintoken": token,
            "UserRandomNum": rnd,
        }
        if check:
            data["Frm_Loginchecktoken"] = check
        resp = self._post(LOGIN_PATH, data, allow_redirects=True)
        # "/" всегда отдаёт фрейм входа, поэтому успех проверяем по защищённой странице
        probe = self._get(BACKUP_PAGE).text
        sid_after = self.s.cookies.get("SID")

        def _has_login_form(t: str) -> bool:
            return ("passwordSHA256" in t) or ('id="Frm_Password"' in t)

        logged_in = not _has_login_form(probe)

        if DEBUG:
            print("[debug] ===== LOGIN =====")
            print(f"[debug] user={self.user!r} pass_len={len(self.password)}")
            print(f"[debug] Frm_Logintoken={token} Frm_Loginchecktoken={check} UserRandomNum={rnd}")
            print(f"[debug] Password(sha256)={pw_hash}")
            print(f"[debug] POST / -> HTTP {resp.status_code}, len={len(resp.text)}, "
                  f"login_form={_has_login_form(resp.text)}")
            print(f"[debug] SID before={sid_before} after={sid_after}")
            print(f"[debug] protected page len={len(probe)}, login_form={_has_login_form(probe)}, "
                  f"token_on_page={self._session_token(probe)}")
            print(f"[debug] logged_in={logged_in}")

        if not logged_in:
            raise ZteError(
                "вход не удался — проверь логин/пароль "
                "(запусти с PONKEY_DEBUG=1 для деталей)"
            )

    def device_info(self) -> Tuple[Optional[str], Optional[str]]:
        """Пытается считать GPON SN и MAC со страницы статуса."""
        sn = mac = None
        for path in INFO_PATHS:
            try:
                t = self._get(path).text
            except requests.RequestException:
                continue
            if sn is None:
                m = re.search(r"\b([0-9A-Fa-f]{16})\b", t)
                if m:
                    sn = m.group(1).upper()
            if mac is None:
                m = re.search(r"\b([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\b", t)
                if m:
                    mac = m.group(1)
            if sn and mac:
                break
        return sn, mac

    @staticmethod
    def _session_token(html: str) -> Optional[str]:
        m = (re.search(r'Frm_Logintoken["\']?\s*[,:=]\s*["\'](\d{6,})', html)
             or re.search(r'creatHiddenInput\(\s*["\']Frm_Logintoken["\']\s*,\s*["\'](\d{6,})', html)
             or re.search(r'name=["\']Frm_Logintoken["\'][^>]*value=["\'](\d{6,})', html)
             or re.search(r'(?:UPLOAD_ENV|_sessionTOKEN|sessionToken)["\']?\s*[,:=]\s*["\']?(\d{6,})', html)
             or re.search(r"\b(\d{16})\b", html))
        return m.group(1) if m else None

    def download_config(self) -> bytes:
        """Выгружает config.bin: 3-шаговый флоу ZTE F680, ответ base64 → bytes."""
        page = self._get(BACKUP_PAGE).text
        token = self._session_token(page)
        if not token:
            raise ZteError(
                "не нашёл session-токен на странице бэкапа. "
                "Сними его из DevTools (значение UPLOAD_ENV) и подставь вручную."
            )

        # шаг 1: подтверждаем токен сессии
        r1 = self.s.post(
            self.base + CHECK_TOKEN_PATH,
            data=f"UPLOAD_ENV={token}&".encode(),
            headers={"Content-Type": "text/plain;charset=UTF-8"},
            timeout=self.timeout,
        )
        if "SUCC" not in r1.text.upper():
            raise ZteError(f"checkSessionToken не вернул SUCC (токен {token}): {r1.text[:80]!r}")

        # шаг 2: запрашиваем экспорт (ответ бывает сырым бинарём или base64)
        url = f"/getpage.gch?pid=101&&{token}&nextpage=manager_dev_config_t.gch"
        r2 = self.s.post(self.base + url, files={"config": (None, "")}, timeout=self.timeout)

        raw = r2.content
        text = r2.text
        if DEBUG:
            print("[debug] ===== EXPORT =====")
            print(f"[debug] content_len={len(raw)} text_len={len(text)} "
                  f"ctype={r2.headers.get('Content-Type')!r}")
            print(f"[debug] content[:16]={raw[:16]!r}")
            print(f"[debug] text[:64]={text[:64]!r}")

        # вариант A: сырой бинарь — сигнатура прямо в первых байтах
        if raw[:4] == CONFIG_MAGIC:
            return raw

        # вариант B: base64-текст (возможны переносы строк/пробелы)
        b64 = re.sub(r"[^A-Za-z0-9+/=]", "", text).rstrip("=")
        pad = len(b64) % 4
        if pad in (2, 3):
            b64 += "=" * (4 - pad)
        try:
            dec = base64.b64decode(b64)
        except Exception:
            dec = b""
        if dec[:4] == CONFIG_MAGIC:
            return dec

        raise ZteError(
            f"ответ экспорта не распознан: content[:8]={raw[:8]!r}, "
            f"text[:48]={text[:48]!r} (запусти с PONKEY_DEBUG=1 для головы ответа)"
        )

    def probe(self) -> str:
        """Диагностика: что видно на странице входа (для отладки флоу)."""
        r = self._get(LOGIN_PATH)
        info = [f"GET {LOGIN_PATH} -> HTTP {r.status_code}, {len(r.text)} символов"]
        info.append(f"cookies: {self.s.cookies.get_dict()}")
        info.append(f"  sha256.js подключён: {'sha256' in r.text.lower()}")
        info.append(f"  Frm_Logintoken: {self._hidden(r.text, 'Frm_Logintoken') or '—'}")
        info.append(f"  Frm_Loginchecktoken: {self._hidden(r.text, 'Frm_Loginchecktoken') or '—'}")
        info.append(f"  passwordSHA256() в HTML: {'passwordSHA256' in r.text}")
        return "\n".join(info)
