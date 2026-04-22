import datetime
import random
import sys
import time
from email.utils import parsedate_to_datetime

import openstack

# --- КОНФИГУРАЦИЯ ---
AUTH_ARGS = {
    "auth_url": "https://cloud.api.selcloud.ru/identity/v3",
    "project_id": "df6f3faaaf264e8d9d2c7c5417b4d06c",
    "username": "Acacia",
    "password": "87ir$4|^xrr?}98qK52#",
    "user_domain_name": "579620",
    "project_domain_name": "579620",
}

REGION = "ru-3"
EXT_NET_ID = "966826e6-d301-4bb5-aa13-77a324d15f0d"
TARGET_SUBNET_ID = "53b0d1b5-a8f8-40aa-9c16-b2a60468c2ca"
LOG_FILE = "hunt_log.txt"

# Мягкий лимитер, чтобы не бомбить API непрерывно
MIN_REQUEST_INTERVAL_SEC = 1.2

# Параметры backoff для 429/5xx
BACKOFF_BASE_SEC = 1.5
BACKOFF_MAX_SEC = 30.0
JITTER_SEC = 0.6


def log(message: str, also_print: bool = True):
    """Пишет сообщение в файл лога с временной меткой."""
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    line = f"[{timestamp}] {message}"

    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")

    if also_print:
        print(line)


def _get_http_status(exc: Exception):
    return getattr(exc, "http_status", None) or getattr(exc, "status_code", None)


def _get_response_headers(exc: Exception) -> dict:
    response = getattr(exc, "response", None)
    if response is None:
        return {}
    headers = getattr(response, "headers", None)
    return dict(headers) if headers else {}


def _get_retry_after_seconds(headers: dict):
    """Парсит Retry-After (секунды или HTTP-date)."""
    if not headers:
        return None

    raw = headers.get("Retry-After") or headers.get("retry-after")
    if not raw:
        return None

    # Вариант 1: число секунд
    try:
        sec = int(raw)
        return max(0, sec)
    except (ValueError, TypeError):
        pass

    # Вариант 2: дата
    try:
        dt = parsedate_to_datetime(raw)
        now = datetime.datetime.now(datetime.timezone.utc)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return max(0, int((dt - now).total_seconds()))
    except Exception:
        return None


def extract_error_details(e: Exception) -> str:
    """
    Пытается вытащить максимально подробное описание ошибки от Selectel/OpenStack.
    Возвращает строку с типом, HTTP-кодом (если есть) и сообщением.
    """
    error_type = type(e).__name__
    http_status = _get_http_status(e)
    response_body = getattr(e, "response", None)

    body_detail = ""
    if response_body is not None:
        try:
            body_json = response_body.json()
            for _, val in body_json.items():
                if isinstance(val, dict):
                    neutron_msg = val.get("message", "")
                    neutron_type = val.get("type", "")
                    if neutron_msg:
                        body_detail = f" | API: [{neutron_type}] {neutron_msg}"
                    break
        except Exception:
            try:
                body_detail = f" | Body: {response_body.text[:200]}"
            except Exception:
                pass

    if http_status:
        return f"{error_type} HTTP {http_status}: {e}{body_detail}"
    return f"{error_type}: {e}{body_detail}"


def compute_backoff_seconds(exc: Exception, consecutive_failures: int) -> float:
    """
    Для 429 и 5xx ошибок:
    1) уважаем Retry-After от сервера,
    2) иначе используем exponential backoff + jitter.
    """
    status = _get_http_status(exc)
    headers = _get_response_headers(exc)

    if status == 429 or (status is not None and 500 <= status <= 599):
        retry_after = _get_retry_after_seconds(headers)
        if retry_after is not None:
            return float(retry_after) + random.uniform(0, JITTER_SEC)

        exp = min(BACKOFF_MAX_SEC, BACKOFF_BASE_SEC * (2 ** max(0, consecutive_failures - 1)))
        return exp + random.uniform(0, JITTER_SEC)

    # Для остальных ошибок — короткая пауза
    return 2.0 + random.uniform(0, 0.4)


def start_hunting():
    conn = openstack.connect(region_name=REGION, **AUTH_ARGS)

    header = (
        f"Охота начата | Регион: {REGION} | "
        f"Подсеть: {TARGET_SUBNET_ID} | "
        f"Внешняя сеть: {EXT_NET_ID}"
    )
    log(header)
    log("-" * 70)

    attempt = 0
    total_success_ms = []
    total_fail_ms = []
    consecutive_failures = 0
    last_request_end = 0.0

    while True:
        # Глобальный троттлинг между запросами
        now = time.monotonic()
        wait_for_interval = MIN_REQUEST_INTERVAL_SEC - (now - last_request_end)
        if wait_for_interval > 0:
            time.sleep(wait_for_interval)

        attempt += 1
        t_start = time.perf_counter()

        try:
            fip = conn.network.create_ip(
                floating_network_id=EXT_NET_ID,
                subnet_id=TARGET_SUBNET_ID,
            )
            elapsed_ms = (time.perf_counter() - t_start) * 1000
            total_success_ms.append(elapsed_ms)
            consecutive_failures = 0

            success_msg = (
                f"[УСПЕХ] Попытка #{attempt} | "
                f"IP: {fip.floating_ip_address} | "
                f"ID: {fip.id} | "
                f"Время запроса: {elapsed_ms:.1f} мс"
            )
            log(success_msg)
            log(f"Среднее время успешных запросов: {sum(total_success_ms)/len(total_success_ms):.1f} мс")
            log(f"Всего неудачных попыток до успеха: {attempt - 1}")
            log("Работа завершена.")
            break

        except Exception as e:
            elapsed_ms = (time.perf_counter() - t_start) * 1000
            total_fail_ms.append(elapsed_ms)
            consecutive_failures += 1

            error_detail = extract_error_details(e)
            fail_msg = (
                f"[НЕУДАЧА] Попытка #{attempt} | "
                f"Время запроса: {elapsed_ms:.1f} мс | "
                f"Ошибка: {error_detail}"
            )
            log(fail_msg, also_print=True)

            avg_fail = sum(total_fail_ms) / len(total_fail_ms)
            sleep_sec = compute_backoff_seconds(e, consecutive_failures)

            sys.stdout.write(
                f"\r[Попытка {attempt}] Последний запрос: {elapsed_ms:.0f} мс | "
                f"Среднее (неудача): {avg_fail:.0f} мс | "
                f"Пауза: {sleep_sec:.1f} c ...   "
            )
            sys.stdout.flush()

            time.sleep(sleep_sec)

        finally:
            last_request_end = time.monotonic()


if __name__ == "__main__":
    try:
        start_hunting()
    except KeyboardInterrupt:
        print()
        log("[ПРЕРВАНО] Охота остановлена пользователем (Ctrl+C).")
