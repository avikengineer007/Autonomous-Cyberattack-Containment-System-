from __future__ import annotations

import json
from collections import deque
from typing import Deque, Iterator, Optional, Union

from .models import DnsEvent, FlowEvent


class TelemetryIngestor:
    """Parses Zeek JSON (conn.log, dns.log) and Suricata EVE JSON into typed events."""

    def __init__(self, max_queue_size: int = 10000) -> None:
        self.queue: Deque[Union[FlowEvent, DnsEvent]] = deque(maxlen=max_queue_size)
        self.dropped_count: int = 0

    def _enqueue(self, event: Union[FlowEvent, DnsEvent]) -> None:
        if len(self.queue) == self.queue.maxlen:
            self.dropped_count += 1
        self.queue.append(event)

    def ingest_zeek_conn_line(self, line: str) -> Optional[FlowEvent]:
        line = line.strip()
        if not line or line.startswith("#"):
            return None
        data = json.loads(line)
        event = FlowEvent(
            ts=float(data.get("ts", 0.0)),
            src_ip=str(data["id.orig_h"]),
            dst_ip=str(data["id.resp_h"]),
            src_port=int(data.get("id.orig_p", 0)),
            dst_port=int(data.get("id.resp_p", 0)),
            proto=str(data.get("proto", "tcp")).lower(),
            bytes_out=int(data.get("orig_bytes") or 0),
            bytes_in=int(data.get("resp_bytes") or 0),
            packets_out=int(data.get("orig_pkts") or 0),
            packets_in=int(data.get("resp_pkts") or 0),
            duration=float(data.get("duration") or 0.0),
            src_mac=data.get("orig_l2_addr"),
        )
        self._enqueue(event)
        return event

    def ingest_zeek_dns_line(self, line: str) -> Optional[DnsEvent]:
        line = line.strip()
        if not line or line.startswith("#"):
            return None
        data = json.loads(line)
        event = DnsEvent(
            ts=float(data.get("ts", 0.0)),
            src_ip=str(data["id.orig_h"]),
            query=str(data.get("query", "")),
            qtype=str(data.get("qtype_name", "A")),
            rcode=str(data.get("rcode_name", "NOERROR")),
        )
        self._enqueue(event)
        return event

    def ingest_suricata_eve_line(self, line: str) -> Optional[Union[FlowEvent, DnsEvent]]:
        line = line.strip()
        if not line:
            return None
        data = json.loads(line)
        etype = data.get("event_type")
        if etype == "flow":
            flow = data.get("flow", {})
            event = FlowEvent(
                ts=float(data.get("timestamp_epoch", 0.0)),
                src_ip=str(data["src_ip"]),
                dst_ip=str(data["dest_ip"]),
                src_port=int(data.get("src_port", 0)),
                dst_port=int(data.get("dest_port", 0)),
                proto=str(data.get("proto", "tcp")).lower(),
                bytes_out=int(flow.get("bytes_toserver", 0)),
                bytes_in=int(flow.get("bytes_toclient", 0)),
                packets_out=int(flow.get("pkts_toserver", 0)),
                packets_in=int(flow.get("pkts_toclient", 0)),
            )
            self._enqueue(event)
            return event
        if etype == "dns":
            dns = data.get("dns", {})
            event = DnsEvent(
                ts=float(data.get("timestamp_epoch", 0.0)),
                src_ip=str(data["src_ip"]),
                query=str(dns.get("rrname", "")),
                qtype=str(dns.get("rrtype", "A")),
                rcode=str(dns.get("rcode", "NOERROR")),
            )
            self._enqueue(event)
            return event
        return None

    def drain(self) -> Iterator[Union[FlowEvent, DnsEvent]]:
        while self.queue:
            yield self.queue.popleft()
