"""Base class for OsintKit modules."""
import logging
import requests

log = logging.getLogger("osintkit.modules")


class BaseOsintModule:
    def __init__(self, target: str, target_type: str, timeout: int = 15):
        self.target = target
        self.target_type = target_type
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "OsintKit/1.0 (Passive Recon)"})

    def run(self) -> dict:
        raise NotImplementedError

    def _get(self, url: str, params: dict = None, headers: dict = None):
        try:
            return self.session.get(url, params=params, headers=headers,
                                    timeout=self.timeout)
        except requests.RequestException as e:
            log.debug("GET %s failed: %s", url, e)
            return None
