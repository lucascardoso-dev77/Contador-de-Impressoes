"""Contadores de Impressão - Sistema de Relatório de Páginas (SNMP v1/v2c).

Desenvolvido por Lucas Cardoso | TIC UAI MOC
Uso: python contador_impressao.py
"""
from __future__ import annotations

import base64
import csv
import http.client
import os
import random
import re
import socket
import sqlite3
import ssl
import sys
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path

from PySide6.QtCore import QByteArray, QDate, QRectF, QSize, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QButtonGroup, QComboBox, QDateEdit, QDialog,
    QDialogButtonBox, QFileDialog, QFormLayout, QFrame, QHBoxLayout, QHeaderView,
    QInputDialog, QProgressDialog,
    QLabel, QLineEdit, QMainWindow, QMessageBox, QPushButton, QSpinBox,
    QStackedWidget, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

APP_NAME = "ContadorImpressao"

# ====================================================================== SNMP
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_HR_DEVICE_DESCR = "1.3.6.1.2.1.25.3.2.1.3.1"
OID_PAGE_COUNT = "1.3.6.1.2.1.43.10.2.1.4"  # prtMarkerLifeCount (Printer-MIB)
_HP = "1.3.6.1.4.1.11.2.3.9.4.2.1.4.1.2"  # HP-LASERJET-COMMON-MIB
COUNTERS = {  # nome na tela -> OID ("" = padrão)
    "Padrão (Printer-MIB)": "",
    "HP - total de páginas": _HP + ".5.0",
    "HP - páginas preto e branco": _HP + ".6.0",
    "HP - páginas coloridas": _HP + ".7.0",
    "HP web - Página de uso (impressões)": "web:impressoes",
    "HP web - Página de uso (equivalente A4)": "web:equivalente",
}
HP_USAGE_PATH = "/hp/device/InternalPages/Index?id=UsagePage"


def counter_name(oid: str) -> str:
    return next((n for n, o in COUNTERS.items() if o == oid), oid)


class SnmpError(Exception):
    pass


def _tlv(tag: int, data: bytes) -> bytes:
    n = len(data)
    if n < 128:
        return bytes([tag, n]) + data
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + data


def _int(value: int) -> bytes:
    return _tlv(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big", signed=True))


def _oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.strip(".").split(".")]
    out = bytearray()
    for sub in [parts[0] * 40 + parts[1]] + parts[2:]:
        chunk = [sub & 0x7F]
        sub >>= 7
        while sub:
            chunk.append(0x80 | (sub & 0x7F))
            sub >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, bytes(out))


def _read(buf: bytes, pos: int) -> tuple[int, bytes, int]:
    tag, length = buf[pos], buf[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    if pos + length > len(buf):
        raise SnmpError("resposta truncada")
    return tag, buf[pos:pos + length], pos + length


def _decode_oid(data: bytes) -> str:
    subs, value = [], 0
    for byte in data:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            subs.append(value)
            value = 0
    first = min(subs[0] // 40, 2)
    return ".".join(map(str, [first, subs[0] - first * 40] + subs[1:]))


def snmp_request(ip: str, oid: str, community: str = "public", version: str = "2c",
                 next_: bool = False, timeout: float = 2.0, retries: int = 1,
                 port: int = 161):
    """Faz um GET (ou GETNEXT) e devolve (oid, valor)."""
    req_id = random.randint(1, 0x7FFFFFFF)
    varbind = _tlv(0x30, _oid(oid) + _tlv(0x05, b""))
    pdu = _tlv(0xA1 if next_ else 0xA0,
               _int(req_id) + _int(0) + _int(0) + _tlv(0x30, varbind))
    message = _tlv(0x30, _int(0 if version == "1" else 1)
                   + _tlv(0x04, community.encode()) + pdu)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        for _ in range(retries + 1):
            try:
                sock.sendto(message, (ip, port))
                while True:
                    data, _addr = sock.recvfrom(65535)
                    result = _parse_response(data, req_id)
                    if result is not None:
                        return result
            except socket.timeout:
                continue
            except OSError as exc:
                raise SnmpError(f"erro de rede: {exc}") from exc
    raise SnmpError("sem resposta (verifique IP, SNMP ativado e community)")


def _parse_response(data: bytes, req_id: int):
    try:
        _, msg, _ = _read(data, 0)
        _, _, pos = _read(msg, 0)          # versão
        _, _, pos = _read(msg, pos)        # community
        tag, pdu, _ = _read(msg, pos)      # PDU
        if tag != 0xA2:
            return None
        _, rid, pos = _read(pdu, 0)
        if int.from_bytes(rid, "big", signed=True) != req_id:
            return None
        _, status, pos = _read(pdu, pos)
        _, _, pos = _read(pdu, pos)        # error-index
        if int.from_bytes(status, "big"):
            raise SnmpError(f"a impressora recusou o pedido (erro {status[-1]})")
        _, binds, _ = _read(pdu, pos)
        _, bind, _ = _read(binds, 0)
        _, oid_raw, pos = _read(bind, 0)
        vtag, raw, _ = _read(bind, pos)
    except (IndexError, ValueError) as exc:
        raise SnmpError("resposta SNMP inválida") from exc

    if vtag == 0x02:
        value = int.from_bytes(raw, "big", signed=True)
    elif vtag in (0x41, 0x42, 0x43, 0x46):  # Counter32, Gauge, TimeTicks, Counter64
        value = int.from_bytes(raw, "big")
    elif vtag == 0x04:
        value = raw.decode("utf-8", "replace").strip("\x00 ")
    else:
        value = None
    return _decode_oid(oid_raw), value


class _IdText(HTMLParser):
    """Guarda o texto de cada elemento que tem id."""

    def __init__(self):
        super().__init__()
        self.values: dict[str, str] = {}
        self._current = None

    def handle_starttag(self, tag, attrs):
        self._current = dict(attrs).get("id") or self._current

    def handle_endtag(self, tag):
        if tag in ("td", "th", "tr", "table", "div"):
            self._current = None

    def handle_data(self, data):
        if self._current and data.strip():
            self.values[self._current] = self.values.get(self._current, "") + data.strip()


def parse_hp_usage(html: str, kind: str) -> int:
    parser = _IdText()
    parser.feed(html)
    if kind == "equivalente":
        texts = [parser.values.get("UsagePage.EquivalentImpressionsTable.Total.Total")]
    else:  # soma impressão, cópia etc. (cada seção tem o seu total)
        pattern = re.compile(r"UsagePage\.ImpressionsByMediaSizeTable\.\w+\.TotalTotal")
        texts = [v for k, v in parser.values.items() if pattern.fullmatch(k)]
    # a HP escreve 65,741.4 (vírgula separa milhar)
    if not texts or not all(t and re.fullmatch(r"\d[\d,]*(\.\d+)?", t) for t in texts):
        raise SnmpError("a Página de uso não mostrou o total (pode exigir login)")
    return round(sum(float(t.replace(",", "")) for t in texts))


class _Forms(HTMLParser):
    """Lê os formulários da página e o valor inicial de cada campo."""

    def __init__(self):
        super().__init__()
        self.forms: list[dict] = []
        self._form = None
        self._select = None

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "form":
            self._form = {"action": a.get("action", ""), "fields": {},
                          "password": None, "submit": False}
            self.forms.append(self._form)
            return
        form = self._form
        if form is None:
            return
        name, kind = a.get("name"), a.get("type", "text").lower()
        if tag == "select":
            self._select = name
        elif tag == "option" and self._select:
            # fica a opção marcada; se houver a de administrador, ela vence
            value = a.get("value", "")
            current = form["fields"].get(self._select)
            if (current is None or "selected" in a or "admin" in value.lower()) \
                    and "admin" not in (current or "").lower():
                form["fields"][self._select] = value
        elif tag in ("input", "button") and name:
            if tag == "button" or kind in ("submit", "image"):
                if not form["submit"] and kind not in ("button", "reset"):
                    form["fields"][name], form["submit"] = a.get("value", ""), True
            elif kind == "password":
                form["password"] = name
            elif kind in ("checkbox", "radio"):
                if "checked" in a:
                    form["fields"][name] = a.get("value", "on")
            elif kind not in ("button", "reset"):
                form["fields"][name] = a.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "select":
            self._select = None


class _SameHost(urllib.request.HTTPRedirectHandler):
    """Não deixa a impressora redirecionar para outro endereço nem sair do HTTPS."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        if old.hostname != new.hostname or (old.scheme == "https" and new.scheme != "https"):
            raise SnmpError("a impressora tentou redirecionar para outro endereço")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# senhas recusadas: não insiste sozinho, para não bloquear a conta na impressora
REFUSED: set[tuple[str, str]] = set()


def read_hp_web(ip: str, kind: str, timeout: float, password: str = "") -> int:
    # Impressoras usam certificado próprio, por isso ele não é validado.
    # Use somente na rede interna. A senha só é enviada por HTTPS.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),  # impressora é local: ignora o proxy
        urllib.request.HTTPSHandler(context=context),
        urllib.request.HTTPCookieProcessor(), _SameHost())

    def fetch(url, data=None):
        with opener.open(url, data, timeout=max(timeout, 10)) as response:
            return response.geturl(), response.read(2_000_000).decode("utf-8", "replace")

    error = None
    for scheme in ("https",) if password else ("https", "http"):
        base = f"{scheme}://{ip}"
        try:
            url, html = fetch(base + HP_USAGE_PATH)
            try:
                return parse_hp_usage(html, kind)
            except SnmpError:
                if not password:
                    raise SnmpError("a Página de uso pede login: informe a senha da impressora")
            return _login_and_read(fetch, base, url, html, ip, kind, password)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            error = exc
    raise SnmpError(f"não abriu a página web da impressora: {error}")


def _login_and_read(fetch, base, url, html, ip, kind, password) -> int:
    if (ip, password) in REFUSED:
        raise SnmpError("senha recusada antes: confira a senha e use Testar conexão")

    def login_form(page):
        parser = _Forms()
        parser.feed(page)
        return next((f for f in parser.forms if f["password"]), None)

    form = login_form(html)
    if not form:
        url, html = fetch(base + "/hp/device/SignIn/Index")
        form = login_form(html)
    if not form:
        raise SnmpError("não encontrei o formulário de login desta impressora")
    target = urllib.parse.urljoin(url, form["action"])
    dest, origin = urllib.parse.urlsplit(target), urllib.parse.urlsplit(base)
    if dest.scheme != "https" or dest.netloc.split(":")[0] != origin.netloc.split(":")[0]:
        raise SnmpError("o formulário de login aponta para outro endereço; senha não enviada")
    fields = {**form["fields"], form["password"]: password}
    fetch(target, urllib.parse.urlencode(fields).encode())
    _, html = fetch(base + HP_USAGE_PATH)
    try:
        return parse_hp_usage(html, kind)
    except SnmpError:
        REFUSED.add((ip, password))
        names = ", ".join(n for n in fields if "token" not in n.lower())
        raise SnmpError(f"o login não funcionou (confira a senha). Campos enviados: {names}")


# ================================================================ SENHAS
_session_passwords: dict[str, str] = {}


def _dpapi(data: bytes, protect: bool) -> bytes:
    """Criptografia do Windows: só o mesmo usuário, no mesmo PC, consegue abrir."""
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]

    buffer = ctypes.create_string_buffer(data, len(data))
    source, result = Blob(len(data), buffer), Blob()
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    function = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    if not function(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        free = ctypes.WinDLL("kernel32").LocalFree
        free.argtypes = [ctypes.c_void_p]
        free(result.data)


def protect_password(password: str) -> str:
    if not password:
        return ""
    if sys.platform == "win32":
        try:
            return "dpapi:" + base64.b64encode(_dpapi(password.encode(), True)).decode()
        except OSError:
            pass  # sem criptografia disponível: guarda só enquanto o programa está aberto
    key = f"mem:{len(_session_passwords)}"  # fora do Windows nada vai para o disco
    _session_passwords[key] = password
    return key


def reveal_password(secret: str) -> str:
    try:
        if secret.startswith("dpapi:"):
            return _dpapi(base64.b64decode(secret[6:]), False).decode()
    except (OSError, ValueError):
        return ""  # banco copiado de outro PC ou usuário
    return _session_passwords.get(secret, "")


def read_page_count(ip, community="public", version="2c", timeout=2.0, port=161,
                    counter="", password="") -> int:
    if counter.startswith("web:"):
        return read_hp_web(ip, counter[4:], timeout, password)
    if counter:  # contador escolhido pelo usuário: nunca cai no padrão em silêncio
        oid, value = snmp_request(ip, counter, community, version,
                                  timeout=timeout, port=port)
        if oid != counter or not isinstance(value, int):
            raise SnmpError("a impressora não tem o contador escolhido")
        return value
    oid, value = snmp_request(ip, OID_PAGE_COUNT, community, version,
                              next_=True, timeout=timeout, port=port)
    if not oid.startswith(OID_PAGE_COUNT + ".") or not isinstance(value, int):
        raise SnmpError("a impressora não informa o contador (Printer-MIB)")
    return value


HP_TREE = "1.3.6.1.4.1.11.2.3.9.4.2"


def find_counters(ip, target: int, community="public", version="2c", timeout=2.0,
                  port=161, progress=lambda n: True, margin=200) -> list[tuple[str, int]]:
    """Percorre os dados HP e devolve os (OID, valor) próximos do número informado."""
    found, oid = [], HP_TREE
    for count in range(30000):
        if count % 50 == 0 and not progress(count):
            break
        try:
            next_oid, value = snmp_request(ip, oid, community, version, next_=True,
                                           timeout=timeout, port=port)
        except SnmpError:
            if count == 0 or not found:
                raise
            break  # fica com o que já encontrou
        if not next_oid.startswith(HP_TREE + ".") or next_oid == oid:
            break
        oid = next_oid
        if isinstance(value, str) and value.isdecimal():
            value = int(value)
        if isinstance(value, int) and abs(value - target) <= margin:
            found.append((oid, value))
    return sorted(found, key=lambda item: abs(item[1] - target))


def read_model(ip, community="public", version="2c", timeout=2.0, port=161) -> str:
    for oid in (OID_HR_DEVICE_DESCR, OID_SYS_DESCR):
        try:
            _, value = snmp_request(ip, oid, community, version,
                                    timeout=timeout, port=port)
            if isinstance(value, str) and value:
                return value
        except SnmpError:
            pass
    return ""


# ================================================================ ARMAZENAMENTO
def data_dir() -> Path:
    if os.environ.get("CONTADOR_DATA"):
        base = Path(os.environ["CONTADOR_DATA"])
    elif sys.platform == "win32":
        base = Path(os.environ.get("APPDATA", Path.home())) / APP_NAME
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support" / APP_NAME
    else:
        base = Path.home() / ".local" / "share" / APP_NAME
    base.mkdir(parents=True, exist_ok=True)
    return base


class Database:
    def __init__(self, path: Path):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS printers(
                id INTEGER PRIMARY KEY, unit TEXT NOT NULL, name TEXT NOT NULL,
                model TEXT, ip TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 161,
                community TEXT NOT NULL, version TEXT NOT NULL,
                pages INTEGER, online INTEGER NOT NULL DEFAULT 0,
                error TEXT, last_read TEXT);
            CREATE TABLE IF NOT EXISTS readings(
                id INTEGER PRIMARY KEY,
                printer_id INTEGER NOT NULL REFERENCES printers(id) ON DELETE CASCADE,
                taken_at TEXT NOT NULL, pages INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
        """)
        for table in ("printers", "readings"):  # atualiza bancos de versões anteriores
            columns = [r[1] for r in self.db.execute(f"PRAGMA table_info({table})")]
            if "counter" not in columns:
                with self.db:
                    self.db.execute(f"ALTER TABLE {table} "
                                    "ADD COLUMN counter TEXT NOT NULL DEFAULT ''")
        if "secret" not in [r[1] for r in self.db.execute("PRAGMA table_info(printers)")]:
            with self.db:
                self.db.execute("ALTER TABLE printers ADD COLUMN secret TEXT NOT NULL DEFAULT ''")

    def setting(self, key: str, default: str) -> str:
        row = self.db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def set_setting(self, key: str, value) -> None:
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (key, str(value)))

    def printers(self) -> list[dict]:
        rows = self.db.execute("SELECT * FROM printers ORDER BY unit, name")
        return [dict(r) for r in rows]

    def save_printer(self, data: dict, printer_id: int | None = None) -> None:
        fields = ("unit", "name", "model", "ip", "port", "community", "version", "counter",
                  "secret")
        data = {"counter": "", "secret": "", **data}
        values = [data[f] for f in fields]
        with self.db:
            if printer_id is None:
                self.db.execute(f"INSERT INTO printers({','.join(fields)}) "
                                f"VALUES({','.join('?' * len(fields))})", values)
            else:
                # trocou de contador: o valor antigo não vale mais
                self.db.execute("UPDATE printers SET pages=NULL, online=0, last_read=NULL, "
                                "error='' WHERE id=? AND counter<>?",
                                (printer_id, data["counter"]))
                self.db.execute(f"UPDATE printers SET {','.join(f + '=?' for f in fields)} "
                                "WHERE id=?", values + [printer_id])

    def delete_printer(self, printer_id: int) -> None:
        with self.db:
            self.db.execute("DELETE FROM printers WHERE id=?", (printer_id,))

    def record(self, printer_id: int, pages: int | None, error: str,
               counter: str = "") -> None:
        now = datetime.now().isoformat(timespec="seconds")
        with self.db:
            if pages is None:
                self.db.execute("UPDATE printers SET online=0, error=? WHERE id=?",
                                (error, printer_id))
                return
            cur = self.db.execute("UPDATE printers SET pages=?, online=1, error='', "
                                  "last_read=? WHERE id=? AND counter=?",
                                  (pages, now, printer_id, counter))
            if cur.rowcount:  # a impressora pode ter sido excluída durante a leitura
                self.db.execute("INSERT INTO readings(printer_id, taken_at, pages, counter) "
                                "VALUES(?,?,?,?)", (printer_id, now, pages, counter))

    def report(self, start: str, end: str) -> list[dict]:
        """Páginas impressas entre as datas (AAAA-MM-DD), inclusive."""
        result = []
        for p in self.printers():
            before = self.db.execute(
                "SELECT pages FROM readings WHERE printer_id=? AND counter=? "
                "AND date(taken_at)<? ORDER BY id DESC LIMIT 1",
                (p["id"], p["counter"], start)).fetchone()
            inside = [r[0] for r in self.db.execute(
                "SELECT pages FROM readings WHERE printer_id=? AND counter=? "
                "AND date(taken_at) BETWEEN ? AND ? ORDER BY id",
                (p["id"], p["counter"], start, end))]
            if not inside:
                first = last = printed = None
            else:
                series = ([before[0]] if before else []) + inside
                first, last = series[0], series[-1]
                # soma só os avanços: um contador zerado (troca de placa) não vira negativo
                printed = sum(max(0, b - a) for a, b in zip(series, series[1:]))
            result.append({**p, "first": first, "last": last, "printed": printed})
        return result


class Poller(QThread):
    result = Signal(int, object, str, str)

    def __init__(self, printers: list[dict], timeout: float):
        super().__init__()
        self.printers, self.timeout = printers, timeout

    def _read_one(self, p: dict):
        try:
            pages = read_page_count(p["ip"], p["community"], p["version"],
                                    self.timeout, p["port"], p["counter"],
                                    reveal_password(p["secret"]))
            self.result.emit(p["id"], pages, "", p["counter"])
        except Exception as exc:  # uma impressora com defeito não derruba as outras
            self.result.emit(p["id"], None, str(exc), p["counter"])

    def run(self):
        with ThreadPoolExecutor(max_workers=16) as pool:
            list(pool.map(self._read_one, self.printers))


# ====================================================================== VISUAL
GREEN, ORANGE, RED = "#1ee07a", "#ff7a1a", "#ff5c5c"

ICONS = {
    "home": '<path d="M3 11 12 3l9 8v10h-6v-6H9v6H3z" fill="C"/>',
    "printer": '<path d="M7 3h10v5H7zM4 9h16a2 2 0 0 1 2 2v7h-4v-4H6v4H2v-7a2 2 0 0 1 2-2zM7 15h10v6H7z" fill="C"/>',
    "report": '<path fill="C" fill-rule="evenodd" d="M5 2h10l5 5v15H5zM8 11h8v2H8zm0 4h8v2H8z"/>',
    "gear": '<circle cx="12" cy="12" r="6" fill="none" stroke="C" stroke-width="4"/><path stroke="C" stroke-width="3" d="M12 2v4M12 18v4M2 12h4M18 12h4M5 5l3 3M16 16l3 3M19 5l-3 3M8 16l-3 3"/>',
    "info": '<path fill="C" fill-rule="evenodd" d="M12 2a10 10 0 1 1 0 20 10 10 0 0 1 0-20zm-1.5 8v8h3v-8zm0-4v2.5h3V6z"/>',
    "pin": '<path fill="C" fill-rule="evenodd" d="M12 2a7 7 0 0 1 7 7c0 5-7 13-7 13S5 14 5 9a7 7 0 0 1 7-7zm0 4.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5z"/>',
}


def svg_pixmap(body: str, width: int, height: int, view="0 0 24 24") -> QPixmap:
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{view}">{body}</svg>'
    pix = QPixmap(width * 2, height * 2)
    pix.fill(Qt.transparent)
    painter = QPainter(pix)
    QSvgRenderer(QByteArray(svg.encode())).render(painter, QRectF(0, 0, width * 2, height * 2))
    painter.end()
    pix.setDevicePixelRatio(2)
    return pix


def icon_pixmap(name: str, size=22, color="white") -> QPixmap:
    return svg_pixmap(ICONS[name].replace('"C"', f'"{color}"'), size, size)


PRINTER_ART = """
<path d="M55 8h80l8 62H47z" fill="#eef2f1"/>
<rect x="18" y="58" width="164" height="72" rx="8" fill="#232827" stroke="#48514e"/>
<rect x="40" y="82" width="120" height="26" fill="#0b0d0d"/>
<path d="M50 100h100l14 42H36z" fill="#e7ebea"/>
<path d="M62 112h76M58 121h84M56 130h60" stroke="#8a918f" stroke-width="3"/>
<circle cx="164" cy="71" r="5" fill="#1ee07a"/>
"""

STYLE = f"""
* {{ font-family: 'Segoe UI', 'Helvetica Neue', Arial; font-size: 14px; color: #eef3f1; }}
QMainWindow, QDialog, QMessageBox {{ background: #0b0f0f; }}
#sidebar {{ background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 #07100e, stop:0.55 #07100e,
            stop:0.8 #0b3a27, stop:1 #07100e); border-right: 1px solid #14563a; }}
#header {{ border-bottom: 1px solid #14563a; }}
#footer {{ background: #07100e; border-top: 1px solid #14563a; }}
#card {{ background: #141919; border: 1px solid #26332f; border-radius: 12px; }}
#hero {{ background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 #101515, stop:0.7 #0f1b17,
         stop:1 #0e6b42); border: 1px solid #1c8a57; border-radius: 12px; }}
#title {{ font-size: 24px; font-weight: bold; }}
#section {{ font-size: 17px; font-weight: bold; }}
#total {{ font-size: 72px; font-weight: bold; color: {GREEN}; }}
#muted {{ color: #a9b5b1; }}
QPushButton {{ background: #16201d; border: 1px solid #1c8a57; border-radius: 6px; padding: 8px 16px; }}
QPushButton:hover {{ background: #1b3a2d; }}
QPushButton:disabled {{ color: #6b7773; border-color: #2c3834; }}
QPushButton#nav {{ text-align: left; border: none; background: transparent; padding: 14px 18px;
                   font-weight: 600; }}
QPushButton#nav:checked {{ background: #12402d; border-left: 4px solid {ORANGE}; }}
QTableWidget {{ background: transparent; border: none; gridline-color: #232d2a;
                selection-background-color: #174a35; }}
QTableWidget::item {{ padding: 4px 10px; border-bottom: 1px solid #232d2a; }}
QHeaderView {{ background: transparent; }}
QHeaderView::section {{ background: #1f2625; border: none; padding: 9px 10px; font-weight: bold; }}
QLineEdit, QSpinBox, QComboBox, QDateEdit {{ background: #101514; border: 1px solid #2f4039;
    border-radius: 5px; padding: 6px 8px; min-height: 20px; }}
"""


def fmt(n) -> str:
    return "—" if n is None else f"{n:,}".replace(",", ".")


def label(text="", name="", align=None) -> QLabel:
    w = QLabel(text)
    w.setObjectName(name)
    if align is not None:
        w.setAlignment(align)
    return w


def picture(pix: QPixmap) -> QLabel:
    w = QLabel()
    w.setPixmap(pix)
    return w


def button(text: str, slot) -> QPushButton:
    b = QPushButton(text)
    b.setCursor(Qt.PointingHandCursor)
    b.clicked.connect(lambda _=False: slot())
    return b


def make_table(headers: list[str]) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().hide()
    t.verticalHeader().setDefaultSectionSize(40)
    t.setShowGrid(False)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setSelectionMode(QAbstractItemView.SingleSelection)
    t.setFocusPolicy(Qt.NoFocus)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
    return t


def cell(text: str, color: str | None = None, icon: str | None = None,
         center=False) -> QTableWidgetItem:
    item = QTableWidgetItem(text)
    if color:
        item.setForeground(QColor(color))
    if icon:
        item.setIcon(QIcon(icon_pixmap(icon, 20, GREEN if icon == "pin" else "white")))
    if center:
        item.setTextAlignment(Qt.AlignCenter)
    return item


def brand_widget() -> QLabel:
    """Logo oficial (embutido no fim deste arquivo), em versão para fundo escuro."""
    pix = QPixmap()
    pix.loadFromData(base64.b64decode(LOGO_PNG))
    return picture(pix.scaledToWidth(190, Qt.SmoothTransformation))


# ====================================================================== JANELAS
class PrinterDialog(QDialog):
    def __init__(self, parent, db: Database, printer: dict | None = None):
        super().__init__(parent)
        self.setWindowTitle("Editar impressora" if printer else "Adicionar impressora")
        self.setMinimumWidth(460)
        self.timeout = float(db.setting("timeout", "2"))
        p = printer or {}
        self.unit = QLineEdit(p.get("unit", ""))
        self.unit.setPlaceholderText("Ex.: UAI MOC")
        self.name = QLineEdit(p.get("name", ""))
        self.name.setPlaceholderText("Ex.: HP LaserJet 4200")
        self.model = QLineEdit(p.get("model", ""))
        self.model.setPlaceholderText("Ex.: HP (vazio = preencher no teste)")
        self.ip = QLineEdit(p.get("ip", ""))
        self.ip.setPlaceholderText("Ex.: 192.168.0.50")
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(p.get("port", 161))
        self.community = QLineEdit(p.get("community", db.setting("community", "public")))
        self.version = QComboBox()
        self.version.addItems(["2c", "1"])
        self.version.setCurrentText(p.get("version", "2c"))

        self.counter = QComboBox()
        self.counter.setEditable(True)  # permite digitar outro OID
        self.counter.addItems(list(COUNTERS))
        self.counter.setCurrentText(counter_name(p.get("counter", "")))

        self.password = QLineEdit(reveal_password(p.get("secret", "")))
        self.password.setEchoMode(QLineEdit.Password)
        self.password.setPlaceholderText("Só para HP web que pede login")

        form = QFormLayout(self)
        for text, widget in (("Unidade *", self.unit), ("Impressora *", self.name),
                             ("Modelo", self.model), ("Endereço IP *", self.ip),
                             ("Porta SNMP", self.port), ("Community", self.community),
                             ("Versão SNMP", self.version), ("Contador", self.counter),
                             ("Senha da página web", self.password)):
            form.addRow(text, widget)
        form.addRow(button("Testar conexão", self.test))
        form.addRow(button("Comparar contadores", self.compare))
        form.addRow(button("Procurar pelo número (HP)", self.search))
        buttons = QDialogButtonBox()
        buttons.addButton("Salvar", QDialogButtonBox.AcceptRole)
        buttons.addButton("Cancelar", QDialogButtonBox.RejectRole)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)

    def data(self) -> dict:
        return {"unit": self.unit.text().strip(), "name": self.name.text().strip(),
                "model": self.model.text().strip(), "ip": self.ip.text().strip(),
                "port": self.port.value(), "community": self.community.text(),
                "version": self.version.currentText(), "counter": self.counter_oid(),
                "secret": protect_password(self.password.text())}

    def counter_oid(self) -> str:
        text = self.counter.currentText().strip()
        return COUNTERS.get(text, text.strip("."))

    def test(self):
        d = self.data()
        args = (d["ip"], d["community"], d["version"], self.timeout, d["port"])
        if not self.valid_counter(d["counter"]):
            return
        REFUSED.clear()  # teste pedido pelo usuário: tenta de novo
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            pages = read_page_count(*args, d["counter"], self.password.text())
            model, error = read_model(*args), ""
        except Exception as exc:
            pages, model, error = None, "", str(exc)
        finally:
            QApplication.restoreOverrideCursor()
        if error:
            QMessageBox.warning(self, "Falha", error)
            return
        if not d["model"]:
            self.model.setText(model)
        QMessageBox.information(self, "Conectado", f"Contador: {fmt(pages)} páginas\n{model}")

    def valid_counter(self, oid: str) -> bool:
        parts = oid.split(".")
        ok = not oid or oid in COUNTERS.values() or (len(parts) > 2 and all(x.isdecimal() for x in parts)
                         and parts[0] in ("0", "1", "2") and int(parts[1]) < 40)
        if not ok:
            QMessageBox.warning(self, "Contador inválido",
                                "Escolha um item da lista ou digite um OID numérico.")
        return ok

    def compare(self):
        d = self.data()
        found = {}
        REFUSED.clear()
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            for name, oid in COUNTERS.items():
                try:
                    value = read_page_count(d["ip"], d["community"], d["version"],
                                            self.timeout, d["port"], oid,
                                            self.password.text())
                    found[f"{name}: {fmt(value)}"] = name
                except Exception:
                    if not oid:  # sem a leitura padrão, confirma se há comunicação
                        snmp_request(d["ip"], OID_SYS_DESCR, d["community"], d["version"],
                                     timeout=self.timeout, port=d["port"])
        except Exception as exc:
            QApplication.restoreOverrideCursor()
            QMessageBox.warning(self, "Falha", str(exc))
            return
        QApplication.restoreOverrideCursor()
        if not found:
            QMessageBox.warning(self, "Nenhum contador",
                                "A impressora não respondeu a nenhum contador conhecido.")
            return
        choice, ok = QInputDialog.getItem(
            self, "Comparar contadores",
            "Imprima a página de configuração da impressora\n"
            "e escolha o valor igual ao total de impressões:", list(found), 0, False)
        if ok:
            self.counter.setCurrentText(found[choice])

    def search(self):
        d = self.data()
        target, ok = QInputDialog.getInt(
            self, "Procurar pelo número",
            "Total de impressões que aparece AGORA na Página de uso:", 0, 0, 2_000_000_000)
        if not ok or not target:
            return
        bar = QProgressDialog("Procurando...", "Parar", 0, 0, self)
        bar.setWindowModality(Qt.WindowModal)
        bar.setMinimumDuration(0)
        bar.show()

        def progress(count):
            bar.setLabelText(f"Procurando... {count} itens lidos")
            QApplication.processEvents()
            return not bar.wasCanceled()

        try:
            found = find_counters(d["ip"], target, d["community"], d["version"],
                                  self.timeout, d["port"], progress)
        except SnmpError as exc:
            QMessageBox.warning(self, "Falha", str(exc))
            return
        finally:
            bar.close()
        if not found:
            QMessageBox.warning(self, "Nada encontrado",
                                "Nenhum contador SNMP está próximo desse número.")
            return
        options = [f"{fmt(value)}   ({oid})" for oid, value in found[:30]]
        choice, ok = QInputDialog.getItem(self, "Contadores encontrados",
                                          "Escolha o valor mais próximo da tela:",
                                          options, 0, False)
        if ok:
            self.counter.setCurrentText(found[options.index(choice)][0])

    def accept(self):
        d = self.data()
        if not self.valid_counter(d["counter"]):
            return
        if not (d["unit"] and d["name"] and d["ip"]):
            QMessageBox.warning(self, "Campos obrigatórios", "Preencha Unidade, Impressora e IP.")
            return
        super().accept()


class MainWindow(QMainWindow):
    def __init__(self, db: Database):
        super().__init__()
        self.db = db
        self.poller: Poller | None = None
        self.report_rows: list[dict] = []
        self.setWindowTitle("Contadores de Impressão")
        self.resize(1280, 760)
        self.setMinimumSize(1080, 660)

        root = QWidget()
        grid = QVBoxLayout(root)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(0)
        middle = QHBoxLayout()
        middle.setSpacing(0)
        self.pages = QStackedWidget()
        right = QVBoxLayout()
        right.setSpacing(0)
        right.addWidget(self._header())
        right.addWidget(self.pages, 1)
        for page in (self._dashboard(), self._printers_page(), self._reports_page(),
                     self._settings_page(), self._about_page()):
            self.pages.addWidget(page)
        middle.addWidget(self._sidebar())
        middle.addLayout(right, 1)
        grid.addLayout(middle, 1)
        grid.addWidget(self._footer())
        self.setCentralWidget(root)

        self.auto_timer = QTimer(self, timeout=self.refresh)
        self.apply_interval()
        clock = QTimer(self, timeout=self.tick)
        clock.start(1000)
        self.tick()
        self.reload()
        QTimer.singleShot(300, self.refresh)

    # ------------------------------------------------------------ estrutura
    def _sidebar(self):
        side = QFrame(objectName="sidebar")
        side.setFixedWidth(240)
        lay = QVBoxLayout(side)
        lay.setContentsMargins(0, 20, 14, 20)
        brand = brand_widget()
        brand.setContentsMargins(22, 0, 0, 18)
        lay.addWidget(brand)
        self.nav = QButtonGroup(self)
        for i, (text, icon) in enumerate((("Dashboard", "home"), ("Impressoras", "printer"),
                                          ("Relatórios", "report"), ("Configurações", "gear"),
                                          ("Sobre", "info"))):
            b = QPushButton(QIcon(icon_pixmap(icon)), "  " + text, objectName="nav")
            b.setCheckable(True)
            b.setIconSize(QSize(22, 22))
            b.setCursor(Qt.PointingHandCursor)
            self.nav.addButton(b, i)
            lay.addWidget(b)
        self.nav.button(0).setChecked(True)
        self.nav.idClicked.connect(self.pages.setCurrentIndex)
        lay.addStretch()
        slogan = label("<i>Conectando<br>pessoas, simplificando<br>soluções.</i>")
        slogan.setContentsMargins(22, 0, 0, 0)
        lay.addWidget(slogan)
        return side

    def _header(self):
        head = QFrame(objectName="header")
        lay = QHBoxLayout(head)
        lay.setContentsMargins(26, 14, 26, 14)
        lay.addWidget(picture(icon_pixmap("printer", 46)))
        titles = QVBoxLayout()
        titles.addWidget(label("Contadores de Impressão", "title"))
        titles.addWidget(label("Sistema de Relatório de Páginas", "muted"))
        lay.addSpacing(16)
        lay.addLayout(titles)
        lay.addStretch()
        self.conn = label()
        self.clock = label()
        lay.addWidget(self.conn)
        lay.addSpacing(24)
        lay.addWidget(self.clock)
        return head

    def _footer(self):
        foot = QFrame(objectName="footer")
        lay = QHBoxLayout(foot)
        lay.setContentsMargins(26, 14, 26, 14)
        self.updated = label("Última atualização: —", "muted")
        lay.addStretch()
        lay.addWidget(self.updated)
        lay.addSpacing(50)
        lay.addWidget(label(f"&lt;/&gt;&nbsp; Desenvolvido por <b style='color:{GREEN}'>"
                            "Lucas Cardoso</b> | TIC UAI MOC"))
        lay.addStretch()
        return foot

    @staticmethod
    def _page():
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(22, 20, 22, 20)
        lay.setSpacing(18)
        return w, lay

    def _card(self, title: str, table: QTableWidget, *buttons):
        card = QFrame(objectName="card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(2, 12, 2, 10)
        top = QHBoxLayout()
        top.setContentsMargins(16, 0, 14, 0)
        top.addWidget(picture(icon_pixmap("printer", 26)))
        top.addWidget(label(title, "section"))
        top.addStretch()
        for b in buttons:
            top.addWidget(b)
        lay.addLayout(top)
        lay.addWidget(table)
        return card

    def _dashboard(self):
        page, lay = self._page()
        hero = QFrame(objectName="hero")
        hero.setFixedHeight(210)
        h = QHBoxLayout(hero)
        h.setContentsMargins(20, 10, 30, 10)
        h.addWidget(picture(svg_pixmap(PRINTER_ART, 220, 165, "0 0 200 150")))
        h.addStretch()
        h.addWidget(picture(icon_pixmap("report", 56)))
        box = QVBoxLayout()
        box.addStretch()
        box.addWidget(label("Total de Páginas Impressas", "title", Qt.AlignCenter))
        self.total = label("0", "total", Qt.AlignCenter)
        box.addWidget(self.total)
        box.addStretch()
        h.addLayout(box)
        h.addStretch()
        h.addWidget(brand_widget())
        lay.addWidget(hero)
        self.dash_table = make_table(["Unidade", "Impressora", "Modelo",
                                      "Total de Páginas", "Status"])
        self.refresh_btn = button("⟳  Atualizar", self.refresh)
        lay.addWidget(self._card("Impressoras Cadastradas", self.dash_table,
                                 self.refresh_btn), 1)
        return page

    def _printers_page(self):
        page, lay = self._page()
        self.manage_table = make_table(["Unidade", "Impressora", "Modelo", "IP",
                                        "Situação"])
        self.manage_table.doubleClicked.connect(lambda _: self.edit_printer())
        lay.addWidget(self._card("Gerenciar Impressoras", self.manage_table,
                                 button("+ Adicionar", self.add_printer),
                                 button("Editar", self.edit_printer),
                                 button("Excluir", self.delete_printer)))
        return page

    def _reports_page(self):
        page, lay = self._page()
        today = QDate.currentDate()
        self.date_from = QDateEdit(QDate(today.year(), today.month(), 1))
        self.date_to = QDateEdit(today)
        bar = QHBoxLayout()
        self.unit_filter = QComboBox()
        self.unit_filter.addItem("Todas as unidades", None)
        self.unit_filter.setMinimumWidth(200)
        self.unit_filter.currentIndexChanged.connect(lambda _: self.load_report())
        bar.addWidget(label("Unidade"))
        bar.addWidget(self.unit_filter)
        bar.addSpacing(16)
        for text, edit in (("De", self.date_from), ("até", self.date_to)):
            edit.setCalendarPopup(True)
            edit.setDisplayFormat("dd/MM/yyyy")
            edit.dateChanged.connect(lambda _: self.load_report())
            bar.addWidget(label(text))
            bar.addWidget(edit)
        bar.addStretch()
        self.report_total = label("", "section")
        bar.addWidget(self.report_total)
        lay.addLayout(bar)
        self.report_table = make_table(["Unidade", "Impressora", "Contador inicial",
                                        "Contador final", "Impressas no período"])
        lay.addWidget(self._card("Relatório por Período", self.report_table,
                                 button("Exportar CSV (Excel)", self.export_csv)))
        return page

    def _settings_page(self):
        page, lay = self._page()
        card = QFrame(objectName="card")
        form = QFormLayout(card)
        form.setContentsMargins(24, 24, 24, 24)
        self.set_community = QLineEdit(self.db.setting("community", "public"))
        self.set_timeout = QSpinBox()
        self.set_timeout.setRange(1, 15)
        self.set_timeout.setSuffix(" s")
        self.set_timeout.setValue(int(self.db.setting("timeout", "2")))
        self.set_interval = QSpinBox()
        self.set_interval.setRange(0, 1440)
        self.set_interval.setSuffix(" min")
        self.set_interval.setSpecialValueText("Desligado")
        self.set_interval.setValue(int(self.db.setting("interval", "30")))
        form.addRow("Community padrão (novas impressoras)", self.set_community)
        form.addRow("Tempo de espera por resposta", self.set_timeout)
        form.addRow("Atualização automática", self.set_interval)
        form.addRow(button("Salvar configurações", self.save_settings))
        lay.addWidget(card)
        lay.addStretch()
        return page

    def _about_page(self):
        page, lay = self._page()
        info = label("<h2>Contadores de Impressão 1.0</h2>"
                     "<p>Leitura de contadores por SNMP (Printer-MIB).</p>"
                     "<p>Desenvolvido por Lucas Cardoso | TIC UAI MOC</p>"
                     f"<p>Banco de dados:<br>{data_dir() / 'contador.db'}</p>")
        info.setTextInteractionFlags(Qt.TextSelectableByMouse)
        info.setWordWrap(True)
        lay.addWidget(info)
        lay.addStretch()
        return page

    # ---------------------------------------------------------------- ações
    def tick(self):
        self.clock.setText(datetime.now().strftime("%d/%m/%Y  %H:%M"))

    def reload(self):
        printers = self.db.printers()
        selected = self.selected_id()
        self.dash_table.setRowCount(len(printers))
        self.manage_table.setRowCount(len(printers))
        for row, p in enumerate(printers):
            if p["online"]:
                status, color = "● Online", GREEN
            elif p["error"]:
                status, color = "● Offline", RED
            else:
                status, color = "● Aguardando", "#a9b5b1"
            common = [cell(p["unit"], icon="pin"), cell(p["name"], icon="printer"),
                      cell(p["model"] or "")]
            st = cell(status, color, center=True)
            st.setToolTip(p["error"] or "")
            for col, item in enumerate(common + [cell(fmt(p["pages"]), center=True), st]):
                self.dash_table.setItem(row, col, item)
            first = cell(p["unit"], icon="pin")
            first.setData(Qt.UserRole, p["id"])
            manage = [first, cell(p["name"], icon="printer"), cell(p["model"] or ""),
                      cell(p["ip"]), cell(p["error"] or status.lstrip("● "), color)]
            manage[4].setToolTip(p["error"] or "")
            for col, item in enumerate(manage):
                self.manage_table.setItem(row, col, item)
            if p["id"] == selected:
                self.manage_table.selectRow(row)

        self.total.setText(fmt(sum(p["pages"] or 0 for p in printers)))
        online = sum(p["online"] for p in printers)
        color = GREEN if online else "#a9b5b1"
        self.conn.setText(f"<span style='color:{color}'>●</span> "
                          f"{online} de {len(printers)} online")
        last = max((p["last_read"] for p in printers if p["last_read"]), default=None)
        if last:
            when = datetime.fromisoformat(last).strftime("%d/%m/%Y às %H:%M")
            self.updated.setText(f"Última atualização: {when}")
        self.load_report()

    def refresh(self):
        if self.poller and self.poller.isRunning():
            return
        printers = self.db.printers()
        if not printers:
            return
        self.refresh_btn.setEnabled(False)
        self.refresh_btn.setText("Lendo...")
        self.poller = Poller(printers, float(self.db.setting("timeout", "2")))
        self.poller.result.connect(self.on_result)
        self.poller.finished.connect(self.on_finished)
        self.poller.start()

    def on_result(self, printer_id: int, pages, error: str, counter: str):
        self.db.record(printer_id, pages, error, counter)
        self.reload()

    def on_finished(self):
        self.refresh_btn.setEnabled(True)
        self.refresh_btn.setText("⟳  Atualizar")

    def selected_id(self) -> int | None:
        row = self.manage_table.currentRow()
        item = self.manage_table.item(row, 0) if row >= 0 else None
        return item.data(Qt.UserRole) if item else None

    def selected_printer(self) -> dict | None:
        pid = self.selected_id()
        found = next((p for p in self.db.printers() if p["id"] == pid), None)
        if not found:
            QMessageBox.information(self, "Selecione", "Selecione uma impressora na lista.")
        return found

    def add_printer(self):
        dialog = PrinterDialog(self, self.db)
        if dialog.exec():
            self.db.save_printer(dialog.data())
            self.reload()
            self.refresh()

    def edit_printer(self):
        printer = self.selected_printer()
        if not printer:
            return
        dialog = PrinterDialog(self, self.db, printer)
        if dialog.exec():
            self.db.save_printer(dialog.data(), printer["id"])
            self.reload()
            self.refresh()

    def delete_printer(self):
        printer = self.selected_printer()
        if not printer:
            return
        box = QMessageBox(QMessageBox.Question, "Excluir",
                          f"Excluir {printer['name']} e todo o histórico dela?", parent=self)
        yes = box.addButton("Excluir", QMessageBox.DestructiveRole)
        box.addButton("Cancelar", QMessageBox.RejectRole)
        box.exec()
        if box.clickedButton() is yes:
            self.db.delete_printer(printer["id"])
            self.reload()

    def load_report(self):
        rows = self.db.report(self.date_from.date().toString("yyyy-MM-dd"),
                              self.date_to.date().toString("yyyy-MM-dd"))
        unit = self.update_units(rows)
        self.report_rows = [r for r in rows if unit in (None, r["unit"])]
        self.report_table.setRowCount(len(self.report_rows))
        for row, r in enumerate(self.report_rows):
            values = [r["unit"], r["name"], fmt(r["first"]), fmt(r["last"]), fmt(r["printed"])]
            for col, text in enumerate(values):
                self.report_table.setItem(row, col, cell(text, center=col > 1))
        total = sum(r["printed"] or 0 for r in self.report_rows)
        self.report_total.setText(f"Total no período: {fmt(total)} páginas")

    def update_units(self, rows: list[dict]) -> str | None:
        """Atualiza a lista de unidades mantendo a escolhida; devolve a escolhida."""
        combo = self.unit_filter
        selected = combo.currentData()
        combo.blockSignals(True)
        while combo.count() > 1:
            combo.removeItem(1)
        for unit in sorted({r["unit"] for r in rows}):
            combo.addItem(unit, unit)
        combo.setCurrentIndex(max(0, combo.findData(selected)))
        combo.blockSignals(False)
        return combo.currentData()

    def export_csv(self):
        unit = self.unit_filter.currentData()
        slug = "".join(c if c.isalnum() else "_" for c in unit or "todas_as_unidades")
        name = f"relatorio_{slug}_{datetime.now():%Y-%m-%d}.csv"
        path, _ = QFileDialog.getSaveFileName(self, "Exportar", str(Path.home() / name),
                                              "CSV (*.csv)")
        if not path:
            return

        def safe(text):  # impede que o Excel trate texto como fórmula
            text = text or ""
            return "'" + text if text.startswith(("=", "+", "-", "@")) else text

        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                out = csv.writer(f, delimiter=";")
                out.writerow(["Período", self.date_from.text(), self.date_to.text()])
                out.writerow(["Filtro", safe(self.unit_filter.currentText())])
                out.writerow(["Unidade", "Impressora", "Modelo", "IP", "Contador inicial",
                              "Contador final", "Impressas no período", "Contador usado"])
                for r in self.report_rows:
                    out.writerow([safe(r["unit"]), safe(r["name"]), safe(r["model"]),
                                  safe(r["ip"]), r["first"], r["last"], r["printed"],
                                  counter_name(r["counter"])])
                totals: dict[str, int] = {}
                for r in self.report_rows:
                    totals[r["unit"]] = totals.get(r["unit"], 0) + (r["printed"] or 0)
                out.writerow([])
                out.writerow(["Unidade", "Total no período"])
                for name_, total in totals.items():
                    out.writerow([safe(name_), total])
                out.writerow(["Total geral", sum(totals.values())])
        except OSError as exc:
            QMessageBox.warning(self, "Erro ao salvar", f"{exc}\nO arquivo está aberto no Excel?")

    def apply_interval(self):
        minutes = int(self.db.setting("interval", "30"))
        self.auto_timer.stop()
        if minutes:
            self.auto_timer.start(minutes * 60_000)

    def save_settings(self):
        self.db.set_setting("community", self.set_community.text())
        self.db.set_setting("timeout", self.set_timeout.value())
        self.db.set_setting("interval", self.set_interval.value())
        self.apply_interval()
        QMessageBox.information(self, "Pronto", "Configurações salvas.")

    def closeEvent(self, event):
        self.auto_timer.stop()
        if self.poller:
            self.poller.wait()
        super().closeEvent(event)


LOGO_PNG = (
    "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"
    "J3zhAsrgBgAAAABJRU5ErkJggg=="
)


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setStyleSheet(STYLE)
    window = MainWindow(Database(data_dir() / "contador.db"))
    window.show()
    if "--smoke-test" in sys.argv:  # usado pelo GitHub Actions para validar o pacote
        QTimer.singleShot(1500, app.quit)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
