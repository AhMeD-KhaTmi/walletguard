"""Read schema-v2 kernel measurements without turning unknown values into zeros."""

import asyncio
from dataclasses import asdict, dataclass
import ipaddress
import json
import time

from redis.exceptions import RedisError

IP_FIELDS = ("conn_rate_1s", "conn_rate_10s", "syn_rate_10s", "failed_conn_10s", "bytes_in_10s")
HOST_FIELDS = ("egress_bytes_llm_60s", "egress_conns_llm_60s", "unexpected_exec_count")


def integer(value):
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError("integral measurement required")
    if isinstance(value, str) and (not value.isascii() or not value.isdecimal() or len(value) > 20):
        raise ValueError("invalid integral measurement")
    result = int(value)
    if not 0 <= result <= 2**53 - 1:
        raise ValueError("measurement outside exact numeric range")
    return result


@dataclass(frozen=True)
class Group:
    status: str
    values: dict
    available_fields: list
    updated_ms: int | None = None
    age_ms: int | None = None


def empty(fields, status):
    return Group(status, dict.fromkeys(fields), [])


def parse_group(raw, fields, *, now_ms, max_age_ms, future_tolerance_ms=0):
    if not isinstance(raw, dict) or not raw:
        return empty(fields, "missing")
    try:
        stamp = integer(raw.get("updated_ms"))
        available = json.loads(raw.get("available_fields", "null"))
        if (not isinstance(available, list) or any(not isinstance(f, str) for f in available)
                or len(available) != len(set(available)) or not set(available) <= set(fields)):
            raise ValueError("invalid availability metadata")
    except (ValueError, TypeError):
        return empty(fields, "invalid")
    age = now_ms - stamp
    if age < -future_tolerance_ms or age > max_age_ms:
        status = "future" if age < -future_tolerance_ms else "stale"
        return Group(status, dict.fromkeys(fields), [], stamp, age)
    values = dict.fromkeys(fields)
    valid = []
    for name in available:
        try:
            values[name] = integer(raw.get(name))
            valid.append(name)
        except ValueError:
            pass
    status = "fresh" if valid and len(valid) == len(available) else "partial" if valid else "invalid" if available else "warming_up"
    return Group(status, values, sorted(valid), stamp, age)


@dataclass(frozen=True)
class Snapshot:
    status: str
    ip: str | None
    read_ms: int
    ip_signal: Group
    host_signal: Group

    def as_dict(self):
        return asdict(self)

    def features(self):
        conn = self.ip_signal.values["conn_rate_10s"]
        outgoing = self.host_signal.values["egress_bytes_llm_60s"]
        # These are serialization/model placeholders, paired with mandatory
        # indicators. The underlying snapshot retains None for unknown values.
        return {
            "ebpf_conn_rate_10s": conn if conn is not None else 0,
            "ebpf_egress_bytes_60s": outgoing if outgoing is not None else 0,
            "ebpf_ip_available": int(conn is not None),
            "ebpf_host_available": int(outgoing is not None),
            "sensor_status": "fresh" if self.status == "fresh" else "unavailable",
            "sensor_detail": self.status,
            "sensor_ip_status": self.ip_signal.status,
            "sensor_host_status": self.host_signal.status,
            "sensor_ip_updated_ms": self.ip_signal.updated_ms if self.ip_signal.updated_ms is not None else "",
            "sensor_host_updated_ms": self.host_signal.updated_ms if self.host_signal.updated_ms is not None else "",
            "sensor_ip_age_ms": self.ip_signal.age_ms if self.ip_signal.age_ms is not None else "",
            "sensor_host_age_ms": self.host_signal.age_ms if self.host_signal.age_ms is not None else "",
            "sensor_ip_available_fields": json.dumps(self.ip_signal.available_fields, separators=(",", ":")),
            "sensor_host_available_fields": json.dumps(self.host_signal.available_fields, separators=(",", ":")),
        }


class SensorReader:
    def __init__(self, state):
        self.state = state
        self.last_ip = None

    async def read(self, ip=None):
        cfg = self.state.config
        if ip is not None:
            try:
                address = ipaddress.ip_address(ip)
                if not isinstance(address, ipaddress.IPv4Address) or address.is_multicast:
                    raise ValueError("unsupported identity")
                ip = str(address)
            except ValueError:
                return Snapshot("unsupported_identity", None, int(time.time()*1000),
                                empty(IP_FIELDS, "unsupported_identity"), empty(HOST_FIELDS, "not_read"))
            self.last_ip = ip
        try:
            async with asyncio.timeout(cfg.sensor_read_timeout_ms / 1000):
                async with self.state.r.pipeline(transaction=False) as pipe:
                    pipe.get("p20:meta:schema_version")
                    if ip is not None:
                        pipe.hgetall(f"p20:sig:ip:{ip}")
                    pipe.hgetall("p20:sig:host")
                    result = await pipe.execute()
            now = int(time.time()*1000)
            if result[0] != "2":
                return Snapshot("schema_mismatch", ip, now, empty(IP_FIELDS, "schema_mismatch"),
                                empty(HOST_FIELDS, "schema_mismatch"))
        except (RedisError, TimeoutError):
            now = int(time.time()*1000)
            return Snapshot("redis_unavailable", ip, now, empty(IP_FIELDS, "redis_unavailable"),
                            empty(HOST_FIELDS, "redis_unavailable"))
        ip_signal = parse_group(result[1] if ip is not None else {}, IP_FIELDS, now_ms=now,
            max_age_ms=cfg.sensor_ip_max_age_ms, future_tolerance_ms=cfg.sensor_future_tolerance_ms)
        host_signal = parse_group(result[-1], HOST_FIELDS, now_ms=now,
            max_age_ms=cfg.sensor_host_max_age_ms, future_tolerance_ms=cfg.sensor_future_tolerance_ms)
        required = (ip_signal.values["conn_rate_10s"], host_signal.values["egress_bytes_llm_60s"])
        if all(value is not None for value in required):
            status = "fresh"
        elif any(value is not None for value in (*ip_signal.values.values(), *host_signal.values.values())):
            status = "partial"
        elif "future" in (ip_signal.status, host_signal.status):
            status = "clock_mismatch"
        elif "stale" in (ip_signal.status, host_signal.status):
            status = "stale"
        elif "warming_up" in (ip_signal.status, host_signal.status):
            status = "warming_up"
        else:
            status = "unavailable"
        return Snapshot(status, ip, now, ip_signal, host_signal)
