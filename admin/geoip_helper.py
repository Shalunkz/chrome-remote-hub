import ipaddress
import logging
import re
from pathlib import Path
from typing import Dict, Optional, Tuple

logger = logging.getLogger("chrome_remote.geoip")

_reader = None
_reader_loaded = False

_RU_OVERRIDES = {
    "KZ": "Казахстан",
    "RU": "Россия",
    "US": "США",
    "DE": "Германия",
    "NL": "Нидерланды",
    "FR": "Франция",
    "GB": "Великобритания",
    "AE": "ОАЭ",
    "TR": "Турция",
    "UZ": "Узбекистан",
    "KG": "Кыргызстан",
    "BY": "Беларусь",
    "UA": "Украина",
    "CN": "Китай",
    "SG": "Сингапур",
    "FI": "Финляндия",
    "PL": "Польша",
    "CH": "Швейцария",
    "CA": "Канада",
    "JP": "Япония",
    "KR": "Южная Корея",
    "IN": "Индия",
    "GE": "Грузия",
    "AM": "Армения",
    "AZ": "Азербайджан",
}


def country_flag(code: str) -> str:
    c = (code or "").strip().upper()
    if c == "LAN":
        return "🏢"
    if len(c) == 2 and c.isalpha():
        return chr(0x1F1E6 + ord(c[0]) - ord("A")) + chr(0x1F1E6 + ord(c[1]) - ord("A"))
    return "🌐"


def _get_reader(data_dir: Path):
    global _reader, _reader_loaded
    if _reader_loaded:
        return _reader
    _reader_loaded = True
    candidates = [
        data_dir / "geoip" / "country.mmdb",
        Path("/data/geoip/country.mmdb"),
        Path("/app/geoip/country.mmdb"),
    ]
    mmdb_path = next((p for p in candidates if p.is_file()), None)
    if not mmdb_path:
        logger.info("GeoIP country.mmdb not found (optional); public IPs will show without country.")
        return None
    try:
        import maxminddb  # type: ignore

        _reader = maxminddb.open_database(str(mmdb_path))
        logger.info("Loaded GeoIP database: %s", mmdb_path)
    except Exception as exc:
        logger.warning("Failed to load GeoIP database %s: %s", mmdb_path, exc)
        _reader = None
    return _reader


def lookup_country(ip_str: str, data_dir: Path = Path("/data")) -> Tuple[str, str]:
    """Возвращает (country_code, country_name) для IPv4/IPv6 адреса."""
    raw = (ip_str or "").strip()
    if not raw:
        return "", ""
    # Берём первый IP, если пришёл X-Forwarded-For
    if "," in raw:
        raw = raw.split(",")[0].strip()
    try:
        ip_obj = ipaddress.ip_address(raw)
    except ValueError:
        return "", ""

    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
        return "LAN", "Локальная сеть"

    reader = _get_reader(data_dir)
    if reader is None:
        return "", ""
    try:
        rec = reader.get(raw)
        if not isinstance(rec, dict):
            return "", ""
        # Поддержка форматов ipinfo/sapics ({'country_code': 'KZ'}) и MaxMind GeoLite2
        code = str(rec.get("country_code") or "").upper()
        names = {}
        if not code:
            country = rec.get("country") or rec.get("registered_country") or {}
            if isinstance(country, dict):
                code = str(country.get("iso_code") or "").upper()
                names = country.get("names") or {}
            elif isinstance(country, str):
                code = country.upper()
        if not code:
            return "", ""
        name = _RU_OVERRIDES.get(code) or names.get("ru") or names.get("en") or code
        return code, str(name)
    except Exception:
        return "", ""


def lookup_arp_mac(ip_str: str) -> str:
    """Возвращает MAC-адрес клиента из ARP-таблицы хоста (/host_arp или /proc/net/arp),
    если клиент находится в локальном L2-сегменте."""
    raw = (ip_str or "").strip()
    if not raw:
        return ""
    if "," in raw:
        raw = raw.split(",")[0].strip()
    for arp_path in (Path("/host_arp"), Path("/proc/net/arp")):
        if not arp_path.is_file():
            continue
        try:
            text = arp_path.read_text(encoding="utf-8", errors="ignore")
            for line in text.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 4 and parts[0] == raw:
                    mac = parts[3].lower()
                    if mac and mac != "00:00:00:00:00:00":
                        return mac
        except Exception:
            continue
    return ""


def parse_user_agent(ua: str) -> str:
    """Превращает User-Agent в компактную метку вида 'macOS · Safari' или 'Windows · Chrome'."""
    s = (ua or "").strip()
    if not s:
        return "Неизвестное устройство"

    # ОС
    if "iPhone" in s:
        os_name = "iPhone"
    elif "iPad" in s:
        os_name = "iPad"
    elif "Macintosh" in s or "Mac OS X" in s:
        os_name = "macOS"
    elif "Android" in s:
        os_name = "Android"
    elif "Windows NT 10" in s:
        os_name = "Windows 10/11"
    elif "Windows" in s:
        os_name = "Windows"
    elif "Linux" in s:
        os_name = "Linux"
    else:
        os_name = "Другая ОС"

    # Браузер
    if "Edg/" in s:
        br = "Edge"
    elif "YaBrowser" in s:
        br = "Яндекс"
    elif "OPR/" in s or "Opera" in s:
        br = "Opera"
    elif "Firefox/" in s:
        br = "Firefox"
    elif "Chrome/" in s and "Chromium" not in s:
        br = "Chrome"
    elif "Safari/" in s and "Chrome/" not in s:
        br = "Safari"
    else:
        m = re.search(r"([A-Za-z0-9_-]+)/[\d.]+", s)
        br = m.group(1) if m else "Браузер"

    return f"{os_name} · {br}"
