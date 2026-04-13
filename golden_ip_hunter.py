#!/usr/bin/env python3
"""
Selectel Golden IP Hunter v4 — Async Regions + Batch Create
Асинхронный перебор по регионам с пакетным созданием IP за один запрос.
"""

import argparse
import asyncio
import json
import subprocess
import sys
import threading
import time
from collections import Counter
from datetime import datetime

TARGET_SUBNETS = {
    "5.178.85.0/24",
    "5.188.112.0/24",
    "5.188.114.0/24",
    "5.188.113.0/24",
    "5.188.115.0/24",
    "31.129.42.0/24",
    "31.131.251.0/24",
    "31.184.215.0/24",
    "37.9.4.0/24",
    "46.148.227.0/24",
    "46.182.24.0/24",
    "82.202.220.0/24",
    "82.202.252.0/24",
    "87.228.101.0/24",
    "92.53.68.0/24",
    "92.53.74.0/24",
    "109.71.12.0/24",
    "109.71.13.0/24",
    "185.91.52.0/24",
    "185.91.53.0/24",
    "185.91.54.0/24",
    "185.91.55.0/24",
    "188.68.218.0/24",
    "188.68.219.0/24",
    "5.101.50.29",
    "31.184.211.10",
    "31.184.211.12",
    "31.184.254.17",
    "31.184.254.66",
    "37.9.13.45",
    "37.9.13.218",
    "45.92.176.29",
    "45.92.176.31",
    "45.131.40.47",
    "46.148.234.26",
    "46.148.234.28",
    "46.148.234.29",
    "46.148.234.30",
    "46.148.234.233",
    "46.148.235.5",
    "46.148.235.167",
    "77.223.110.35",
    "77.223.110.49",
    "77.244.217.44",
    "78.155.198.17",
    "78.155.198.91",
    "80.249.147.44",
    "80.249.147.225",
    "92.53.77.17",
    "92.53.77.24",
    "92.53.77.28",
    "92.53.77.80",
    "92.53.77.92",
    "92.53.90.36",
    "94.26.229.33",
    "94.26.229.176",
}


class SharedState:
    def __init__(self, keep_count, max_attempts):
        self.lock = threading.Lock()
        self.print_lock = threading.Lock()
        self.found = []
        self.stats = Counter()
        self.attempt = 0
        self.keep_count = keep_count
        self.max_attempts = max_attempts
        self.stop_event = asyncio.Event()
        self.start_time = datetime.now()
        self.dead_regions = set()

        self.pending_delete = {}
        self.failed_deletes = []
        self.delete_count = 0
        self.golden_ids = set()

    def next_attempt(self, count=1):
        with self.lock:
            start = self.attempt + 1
            self.attempt += count
            end = self.attempt
        return start, end

    def should_stop(self):
        if self.stop_event.is_set():
            return True
        with self.lock:
            if len(self.found) >= self.keep_count:
                return True
            if 0 < self.max_attempts < self.attempt:
                return True
        return False

    def add_found(self, result):
        with self.lock:
            self.found.append(result)
            self.golden_ids.add(result["fip_id"])
            count = len(self.found)
            done = count >= self.keep_count
        return count, done

    def add_stat(self, subnet_prefix):
        with self.lock:
            self.stats[subnet_prefix] += 1

    def mark_dead(self, region):
        with self.lock:
            self.dead_regions.add(region)

    def is_dead(self, region):
        with self.lock:
            return region in self.dead_regions

    def track_created(self, fip_id, ip, region):
        with self.lock:
            self.pending_delete[fip_id] = {
                "ip": ip,
                "region": region,
                "created": datetime.now().isoformat(),
            }

    def track_deleted(self, fip_id):
        with self.lock:
            self.pending_delete.pop(fip_id, None)
            self.delete_count += 1

    def track_failed_delete(self, fip_id, ip, region, error):
        with self.lock:
            self.pending_delete.pop(fip_id, None)
            self.failed_deletes.append(
                {
                    "fip_id": fip_id,
                    "ip": ip,
                    "region": region,
                    "error": str(error),
                    "time": datetime.now().isoformat(),
                }
            )

    def get_orphans(self):
        with self.lock:
            return [
                (fip_id, info["ip"], info["region"])
                for fip_id, info in self.pending_delete.items()
                if fip_id not in self.golden_ids
            ]

    def safe_print(self, *args, **kwargs):
        with self.print_lock:
            print(*args, **kwargs, flush=True)


def prefix(ip):
    return ".".join(ip.split(".")[:3])


def is_golden(ip, target_specific=None):
    p = prefix(ip)
    if target_specific:
        return p == target_specific
    return p in TARGET_SUBNETS


def run_cmd(cmd, timeout):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def create_fip_batch(region, count):
    """
    Пытается создать count IP за один запрос через --count.
    Если CLI не поддерживает --count, падает RuntimeError.
    """
    cmd = [
        "openstack",
        "floating",
        "ip",
        "create",
        "external-network",
        "--os-region-name",
        region,
        "--count",
        str(count),
        "-f",
        "json",
    ]
    result = run_cmd(cmd, timeout=180)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Unexpected JSON output: {result.stdout[:200]}") from exc

    if isinstance(data, dict):
        data = [data]

    created = []
    for row in data:
        ip = row.get("floating_ip_address") or row.get("floating_ip")
        fip_id = row.get("id")
        if ip and fip_id:
            created.append((ip, fip_id))

    if not created:
        raise RuntimeError(f"Batch create returned no usable IPs: {result.stdout[:200]}")
    return created


def create_fip_single(region):
    cmd = [
        "openstack",
        "floating",
        "ip",
        "create",
        "external-network",
        "--os-region-name",
        region,
        "-f",
        "value",
        "-c",
        "floating_ip_address",
        "-c",
        "id",
    ]
    result = run_cmd(cmd, timeout=120)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())
    lines = result.stdout.strip().split("\n")
    if len(lines) >= 2:
        return lines[0].strip(), lines[1].strip()
    raise RuntimeError(f"Unexpected output: {result.stdout}")


def create_fips(region, count):
    """
    Возвращает список (ip, id).
    Сначала пытается пакетно, затем fallback на поштучное создание.
    """
    if count <= 1:
        return [create_fip_single(region)]

    try:
        return create_fip_batch(region, count)
    except RuntimeError as e:
        err = str(e).lower()
        if "--count" not in err and "unrecognized" not in err and "expected" not in err:
            raise

        items = []
        for _ in range(count):
            items.append(create_fip_single(region))
        return items


def delete_fip_reliable(fip_id, region, state, ip="?", max_retries=3):
    for attempt in range(1, max_retries + 1):
        try:
            cmd = ["openstack", "floating", "ip", "delete", fip_id, "--os-region-name", region]
            result = run_cmd(cmd, timeout=60)
            if result.returncode == 0:
                verify_cmd = [
                    "openstack",
                    "floating",
                    "ip",
                    "show",
                    fip_id,
                    "--os-region-name",
                    region,
                    "-f",
                    "value",
                    "-c",
                    "id",
                ]
                verify = run_cmd(verify_cmd, timeout=30)
                if verify.returncode != 0:
                    state.track_deleted(fip_id)
                    return True
                if attempt < max_retries:
                    state.safe_print(
                        f"    ⚠ {ip} ({region}) — удаление не подтверждено, повтор {attempt}/{max_retries}..."
                    )
                    time.sleep(2 * attempt)
                continue

            stderr = result.stderr.strip().lower()
            if "not found" in stderr or "no floating" in stderr or "404" in stderr:
                state.track_deleted(fip_id)
                return True

            if attempt < max_retries:
                state.safe_print(
                    f"    ⚠ {ip} ({region}) — ошибка удаления: {result.stderr.strip()[:60]}, повтор {attempt}/{max_retries}..."
                )
                time.sleep(2 * attempt)

        except subprocess.TimeoutExpired:
            if attempt < max_retries:
                state.safe_print(f"    ⚠ {ip} ({region}) — таймаут удаления, повтор {attempt}/{max_retries}...")
                time.sleep(2 * attempt)

        except Exception as e:
            if attempt < max_retries:
                state.safe_print(f"    ⚠ {ip} ({region}) — {e}, повтор {attempt}/{max_retries}...")
                time.sleep(2 * attempt)

    state.safe_print(f"    ✗✗ FAILED DELETE: {ip} (ID: {fip_id}, region: {region})")
    state.track_failed_delete(fip_id, ip, region, "all retries exhausted")
    return False


def cleanup_orphans(state):
    orphans = state.get_orphans()
    if not orphans:
        return

    state.safe_print(f"\n  🧹 Очистка {len(orphans)} незавершённых FIP...")
    for fip_id, ip, region in orphans:
        state.safe_print(f"    Удаляю {ip} ({region})...")
        delete_fip_reliable(fip_id, region, state, ip, max_retries=5)

    remaining = state.get_orphans()
    if remaining:
        state.safe_print(f"  ⚠ Осталось {len(remaining)} неудалённых FIP!")
        for fip_id, ip, region in remaining:
            state.safe_print(f"    ✗ {ip} (ID: {fip_id}, region: {region})")
            state.track_failed_delete(fip_id, ip, region, "orphan cleanup failed")


async def region_worker(region, state, delay, target_subnet, batch_size):
    consecutive_errors = 0
    loop = asyncio.get_running_loop()

    while not state.should_stop():
        if state.is_dead(region):
            return

        start_attempt, _ = state.next_attempt(batch_size)

        try:
            created = await loop.run_in_executor(None, create_fips, region, batch_size)
            consecutive_errors = 0

            for idx, (ip, fip_id) in enumerate(created):
                attempt_num = start_attempt + idx
                state.track_created(fip_id, ip, region)

                p = prefix(ip)
                state.add_stat(p)

                if is_golden(ip, target_subnet):
                    elapsed = datetime.now() - state.start_time
                    result = {
                        "ip": ip,
                        "subnet": f"{p}.0/24",
                        "fip_id": fip_id,
                        "region": region,
                        "attempt": attempt_num,
                        "elapsed": str(elapsed).split(".")[0],
                    }
                    count, done = state.add_found(result)

                    state.safe_print()
                    state.safe_print("★" * 62)
                    state.safe_print(f"  ★  ЗОЛОТОЙ IP #{count} ПОЙМАН!")
                    state.safe_print(f"  ★  IP       : {ip}")
                    state.safe_print(f"  ★  Подсеть  : {p}.0/24")
                    state.safe_print(f"  ★  Регион   : {region}")
                    state.safe_print(f"  ★  FIP ID   : {fip_id}")
                    state.safe_print(f"  ★  Попытка  : #{attempt_num}")
                    state.safe_print(f"  ★  Время    : {elapsed}")
                    state.safe_print("★" * 62)
                    state.safe_print()

                    if done:
                        state.stop_event.set()
                        return
                    continue

                await loop.run_in_executor(None, delete_fip_reliable, fip_id, region, state, ip)
                elapsed = datetime.now() - state.start_time
                state.safe_print(
                    f"  [{attempt_num:>5}] {region} │ {ip:<18} │ {p:>15}.* │ ✗ │ {str(elapsed).split('.')[0]}"
                )

                if state.should_stop():
                    return

        except RuntimeError as e:
            err = str(e).lower()
            consecutive_errors += 1

            if "quota" in err or "limit" in err or "exceeded" in err:
                state.safe_print(f"  [{start_attempt:>5}] {region} │ ⚠ Квота — жду 10с")
                await asyncio.sleep(10)
            else:
                state.safe_print(f"  [{start_attempt:>5}] {region} │ ⚠ {str(e)[:80]}")

            if consecutive_errors >= 5:
                state.safe_print(f"  [!] {region} — 5 ошибок подряд, отключаю")
                state.mark_dead(region)
                return

        except Exception as e:
            consecutive_errors += 1
            state.safe_print(f"  [{start_attempt:>5}] {region} │ ⚠ {e}")

        await asyncio.sleep(delay)


async def hunt(regions, delay, max_attempts, target_subnet, keep_count, workers_per_region):
    state = SharedState(keep_count, max_attempts)

    print("=" * 62)
    print("  🎯  SELECTEL GOLDEN IP HUNTER v4 — ASYNC REGIONS + BATCH")
    print("=" * 62)
    print(f"  Целевых подсетей         : {len(TARGET_SUBNETS)}")
    if target_subnet:
        print(f"  Ищу конкретную           : {target_subnet}.0/24")
    print(f"  Регионы                  : {', '.join(regions)}")
    print(f"  IP за запрос на регион   : {workers_per_region}")
    print(f"  Асинхронных задач        : {len(regions)}")
    print(f"  Задержка между запросами : {delay}с")
    print(f"  Макс. попыток            : {'∞' if max_attempts == 0 else max_attempts}")
    print(f"  Ловлю IP                 : {keep_count} шт.")
    print(f"  Удаление                 : 3 попытки + верификация")
    print("=" * 62)
    print()

    tasks = [
        asyncio.create_task(region_worker(region, state, delay, target_subnet, workers_per_region))
        for region in regions
    ]

    try:
        await asyncio.gather(*tasks)
    except KeyboardInterrupt:
        print("\n\n[*] Остановлено (Ctrl+C)")
        state.stop_event.set()
        await asyncio.sleep(1)

    cleanup_orphans(state)

    elapsed = datetime.now() - state.start_time
    print()
    print("=" * 62)
    print("  📊  ИТОГИ")
    print("=" * 62)
    print(f"  Попыток         : {state.attempt}")
    print(f"  Время           : {str(elapsed).split('.')[0]}")
    print(f"  Успешно удалено : {state.delete_count}")
    print(f"  Поймано золотых : {len(state.found)}")

    if state.found:
        print()
        print("  🏆 Пойманные:")
        for i, r in enumerate(state.found, 1):
            print(f"    {i}. {r['ip']}  ({r['region']})  ID: {r['fip_id']}")

    if state.failed_deletes:
        print()
        print(f"  ⚠⚠⚠  НЕ УДАЛОСЬ УДАЛИТЬ {len(state.failed_deletes)} IP:")
        for fd in state.failed_deletes:
            print(f"    ✗ {fd['ip']}  ID: {fd['fip_id']}  ({fd['region']})")
        print("  ^^^  УДАЛИТЕ ИХ ВРУЧНУЮ В ПАНЕЛИ!  ^^^")

        fail_fname = f"failed_deletes_{datetime.now():%Y%m%d_%H%M%S}.json"
        with open(fail_fname, "w", encoding="utf-8") as f:
            json.dump(state.failed_deletes, f, indent=2, ensure_ascii=False)
        print(f"  💾 Список неудалённых: {fail_fname}")

    if state.stats:
        print()
        print("  Топ-10 подсетей:")
        for p, count in state.stats.most_common(10):
            m = " ★ GOLDEN" if p in TARGET_SUBNETS else ""
            print(f"    {p:>15}.* : {count:>4}{m}")

    if state.dead_regions:
        print()
        print(f"  💀 Мёртвые регионы: {', '.join(state.dead_regions)}")

    print("=" * 62)

    if state.found:
        fname = f"golden_ips_{datetime.now():%Y%m%d_%H%M%S}.json"
        with open(fname, "w", encoding="utf-8") as f:
            json.dump(state.found, f, indent=2, ensure_ascii=False)
        print(f"  💾 {fname}")


def main():
    parser = argparse.ArgumentParser(description="Golden IP Hunter v4 — Async Regions + Batch")
    parser.add_argument(
        "-r",
        "--regions",
        default="ru-1,ru-2,ru-3",
        help="Регионы через запятую (default: ru-1,ru-2,ru-3)",
    )
    parser.add_argument(
        "-d",
        "--delay",
        type=float,
        default=0.5,
        help="Задержка между раундами запросов (default: 0.5)",
    )
    parser.add_argument(
        "-m",
        "--max-attempts",
        type=int,
        default=0,
        help="Макс. попыток суммарно, 0=∞ (default: 0)",
    )
    parser.add_argument("-t", "--target", default=None, help='Конкретная подсеть, напр. "82.202.249"')
    parser.add_argument("-c", "--count", type=int, default=1, help="Сколько золотых IP ловить (default: 1)")
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=2,
        help="Сколько IP создавать за один запрос в каждом регионе (default: 2)",
    )
    args = parser.parse_args()

    print("  Проверка openstack CLI...")
    try:
        r = run_cmd(["openstack", "token", "issue", "-f", "value", "-c", "project_id"], timeout=30)
        if r.returncode == 0:
            print(f"  ✓ Авторизован, project: {r.stdout.strip()}")
        else:
            print(f"  ✗ Ошибка авторизации: {r.stderr.strip()}")
            sys.exit(1)
    except Exception as e:
        print(f"  ✗ {e}")
        sys.exit(1)

    print()
    regions = [r.strip() for r in args.regions.split(",") if r.strip()]
    asyncio.run(
        hunt(
            regions=regions,
            delay=args.delay,
            max_attempts=args.max_attempts,
            target_subnet=args.target,
            keep_count=args.count,
            workers_per_region=args.workers,
        )
    )


if __name__ == "__main__":
    main()
