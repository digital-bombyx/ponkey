<p align="center">
  <img src="assets/ponkey.png" alt="ponkey" width="180">
</p>

<div align="center">
  
# ponkey 🔑

</div>

Выгрузка и расшифровка `config.bin` роутера **ZTE RT-GM-5 / ZXHN F680 V6.0** (Ростелеком, GPON) одной командой: логин в веб-интерфейс → экспорт конфига → расшифровка → готовый список **PPPoE** и учёток веб-интерфейса (включая скрытый `superadmin`).

> ⚠️ **Только для своего роутера.** Инструмент достаёт пароли из конфигурации устройства, к которому у тебя есть легальный доступ. Использование на чужом оборудовании без разрешения владельца недопустимо.

## Что умеет

- `all` — весь путь: вход → выгрузка `config.bin` → расшифровка → `credentials.txt`
- `fetch` — только скачать `config.bin` с роутера
- `decrypt` — расшифровать локальный `config.bin` → `config.xml`
- `extract` — вытащить PPPoE + учётки веб-интерфейса из `config.bin`/`config.xml`
- `dump` — **полный дамп**: PPPoE, веб-учётки, Wi-Fi (SSID+ключи), Telnet, TR-069/ACS, FTP/Samba/DDNS → `dump.txt`
- `probe` — диагностика страницы входа (если не подходит флоу авторизации)

## Установка

```
pip install -r requirements.txt
cp .env.example .env     # и заполнить
```

## Настройка `.env`

```
ROUTER_IP=192.168.1.1
ROUTER_USER=admin
ROUTER_PASS=твой_пароль
GPON_SN=          # можно оставить пустым — скрипт попробует считать с роутера
MAC=              # можно тоже оставить пустым
OUTPUT_DIR=out
```

- **GPON SN** — наклейка снизу роутера, 16 hex-символов (`5A544547XXXXXXXX`).
- **MAC** — там же на наклейке или в веб-интерфейсе.

## Использование

```
py ponkey.py all          # всё и сразу
py ponkey.py decrypt out/config.bin
py ponkey.py dump out/config.bin     # полный дамп всех секретов
```

Результат — в `out/`: `config.bin`, `config.xml`, `credentials.txt`.

### Если авто-выгрузка не сработала

Флоу логина/экспорта у ZTE зависит от прошивки. Если `fetch`/`all` падает:

1. Запусти `py ponkey.py probe` — покажет, что видно на странице входа.
2. Либо выгрузи `config.bin` вручную: веб-интерфейс → **Администрирование → Управление → Экспорт конфигурации**, положи файл в `out/config.bin` и запусти `py ponkey.py decrypt`.
3. Для своей прошивки эндпоинты правятся в `ponkey/router.py` (`BACKUP_PAGE`, `CHECK_TOKEN_PATH`, поля формы логина). Выгрузка идёт в 3 шага: GET страницы бэкапа → `POST /checkSessionToken.gch` (`UPLOAD_ENV=<токен>`) → `POST /getpage.gch?pid=101&&<токен>&…`, ответ приходит в base64.

## Как это работает

RT-GM-5 — перемаркированный ZTE ZXHN F680 V6.0. `config.bin`:

- payload с офсета `79`, **AES-128-ECB** по чанкам (12-байтные заголовки, big-endian);
- ключ = первые 16 hex-символов `MD5(последние_8_символов_SN + MAC_байтами_наоборот)` как ASCII;
- расшифровывается сразу в ZTE `<DB>`-XML; PPPoE лежит в таблице `WANCPPP` (`UserName`/`Password`), веб-учётки — в `User`/`Pass`/`Level`.

## Безопасность

`config.xml` и `credentials.txt` содержат **пароли открытым текстом** — они в `.gitignore`, не коммить их. `.env` тоже игнорируется.

## Благодарности

Алгоритм расшифровки основан на скрипте **[KOTOKOPOLb](https://kotokopolb.ru)** — репозиторий `ZTE-F680-RT-GM5-config-decrypt`. Огромное спасибо автору за разбор формата! 🙏

Общий формат ZTE config.bin — проект [mkst/zte-config-utility](https://github.com/mkst/zte-config-utility).

## Лицензия

MIT
