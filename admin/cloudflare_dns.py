import json
import logging
import secrets
import string
import urllib.error
import urllib.request
from typing import Any, Dict, Optional, Tuple

from config import Config

logger = logging.getLogger("chrome_remote.cloudflare")

CF_API_BASE = "https://api.cloudflare.com/client/v4"


def _random_label(length: int = 8) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "br-" + "".join(secrets.choice(alphabet) for _ in range(length))


class CloudflareDNS:
    """Точечное управление персональными DNS A-записями пользователей в Cloudflare.

    Безопасность: удаляются ИСКЛЮЧИТЕЛЬНО записи по их точному cf_record_id,
    созданному этой панелью. Сторонние сервисы на домене никогда не затрагиваются.
    """

    def __init__(self) -> None:
        self.api_token = Config.CF_API_TOKEN
        self.api_email = Config.CF_API_EMAIL
        self.api_key = Config.CF_API_KEY
        self.zone_id = Config.CF_ZONE_ID

    def is_configured(self) -> bool:
        return bool(self.api_token or (self.api_email and self.api_key))

    def _headers(self) -> Dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self.api_token:
            h["Authorization"] = f"Bearer {self.api_token}"
        elif self.api_email and self.api_key:
            h["X-Auth-Email"] = self.api_email
            h["X-Auth-Key"] = self.api_key
        return h

    def _request(
        self, method: str, path: str, body: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        if not self.is_configured():
            raise RuntimeError("Cloudflare API не настроен в .env сервера.")
        url = f"{CF_API_BASE}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, headers=self._headers(), method=method)
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                parsed = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Cloudflare API HTTP {exc.code}: {err_body[:250]}") from exc
        except Exception as exc:
            raise RuntimeError(f"Ошибка сети Cloudflare API: {exc}") from exc

        if not parsed.get("success"):
            errs = parsed.get("errors") or []
            msg = "; ".join(str(e.get("message") or e) for e in errs) or "Unknown error"
            raise RuntimeError(f"Cloudflare API ошибка: {msg}")
        return parsed

    def resolve_zone_id(self, domain: str) -> str:
        if self.zone_id:
            return self.zone_id
        dom = domain.strip().lower().lstrip("*.")
        res = self._request("GET", f"/zones?name={dom}")
        zones = res.get("result") or []
        if not zones:
            raise RuntimeError(f"Зона '{dom}' не найдена в Cloudflare.")
        self.zone_id = str(zones[0]["id"])
        return self.zone_id

    def create_user_subdomain(
        self,
        domain: str,
        target_ip: str,
        proxied: bool = False,
        username_hint: str = "",
    ) -> Tuple[str, str]:
        dom = domain.strip().lower().lstrip("*.")
        ip = target_ip.strip()
        if not dom or not ip:
            raise RuntimeError("Не указан внешний домен или внешний IP сервера в Настройках.")
        zid = self.resolve_zone_id(dom)
        fqdn = f"{_random_label(8)}.{dom}"
        payload = {
            "type": "A",
            "name": fqdn,
            "content": ip,
            "ttl": 120,
            "proxied": bool(proxied),
            "comment": f"Chrome Remote Hub auto user: {username_hint}"[:100],
        }
        res = self._request("POST", f"/zones/{zid}/dns_records", payload)
        rec = res.get("result") or {}
        rec_id = str(rec.get("id") or "")
        if not rec_id:
            raise RuntimeError("Cloudflare не вернул ID созданной DNS-записи.")
        logger.info("Created Cloudflare DNS A record %s -> %s (id=%s)", fqdn, ip, rec_id)
        return fqdn, rec_id

    def delete_record(self, domain: str, record_id: str) -> bool:
        rec_id = (record_id or "").strip()
        if not rec_id or not self.is_configured():
            return False
        try:
            zid = self.resolve_zone_id(domain)
            self._request("DELETE", f"/zones/{zid}/dns_records/{rec_id}")
            logger.info("Deleted Cloudflare DNS record id=%s", rec_id)
            return True
        except Exception as exc:
            logger.warning("Failed deleting Cloudflare record %s: %s", rec_id, exc)
            return False
