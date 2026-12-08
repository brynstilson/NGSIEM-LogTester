"""Falcon LogScale Collector simulation for Windows event logs.

When the Falcon LogScale Collector's Windows Event Log source (type: wineventlog) ships an event, it
adds @collect.* metadata and, depending on its `format` setting, windows.* fields extracted from the
event. This module builds the same event from Windows event XML, so a parser in NG-SIEM receives what
it would receive from a real collector.

Sources (LogScale documentation, collector 1.9.0-1.12.2):
- Log Collector Metadata:
  https://library.humio.com/falcon-logscale-collector/log-collector-metadata-list.html
- Windows Event Log Source:
  https://library.humio.com/falcon-logscale-collector/log-collector-config-common-source-windows.html
- HEC ingest (how `event` and `fields` become @rawstring and fields):
  https://library.humio.com/logscale-api/log-shippers-hec.html

The collector itself uses LogScale's own ingest API. The tool sends through the cloned connector's HEC
endpoint instead, carrying the collector's fields in HEC's `fields` object, which LogScale adds to the
event as fields. The documentation leaves some value formats unstated; those choices are marked below.
"""
import json
import re
import socket
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from xml_format import xml_problem

FORMATS = ("renderFieldsWithXML", "renderFieldsOnly", "xmlOnly", "xmlWithMessage")
DEFAULT_FORMAT = "renderFieldsWithXML"  # The collector's documented default.
DEFAULT_SOURCE_NAME = "windows_events"
SOURCE_TYPE = "wineventlog"
MAX_SOURCE_NAME = 80
_SOURCE_NAME = re.compile(r"^[A-Za-z0-9_.\-]+$")

# System properties the documentation lists, as (field, element, attribute or None for the text).
SYSTEM_PROPERTIES = (
    ("Provider", "Provider", "Name"),
    ("EventID", "EventID", None),
    ("Version", "Version", None),
    ("Level", "Level", None),
    ("Task", "Task", None),
    ("Opcode", "Opcode", None),
    ("Keywords", "Keywords", None),
    ("TimeCreated", "TimeCreated", "SystemTime"),
    ("EventRecordID", "EventRecordID", None),
    ("ProcessID", "Execution", "ProcessID"),
    ("Channel", "Channel", None),
    ("Computer", "Computer", None),
)


# Messages the collector would render through the Windows message tables, for events whose text
# Microsoft documents. Other events use <RenderingInfo><Message> when the XML has one, and otherwise
# fall back to the raw XML, as the collector does when a message can't be rendered.
MESSAGE_TEMPLATES = {
    # https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/event-id-7036-service-control-manager
    ("Service Control Manager", "7036"): "The {param1} service entered the {param2} state.",
}


def collector_id():
    """A stable ID for this installation's simulated collector.

    The metadata reference describes @collect.id as "The unique ID of the collector"; the Windows page
    describes it as a unique identifier for the event. The metadata reference is followed here.
    """
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"ngsiem-logtester.{socket.getfqdn()}"))


def _local(tag):
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _child(element, name):
    return next((c for c in element if _local(c.tag) == name), None) if element is not None else None


def _documents(text):
    """The event XML documents in text: the whole text as one, or one per line."""
    stripped = (text or "").strip()
    if not stripped:
        return []
    if xml_problem(stripped) is None:
        return [stripped]
    lines = [line.strip() for line in stripped.splitlines() if line.strip()]
    if len(lines) > 1 and all(xml_problem(line) is None for line in lines):
        return lines
    return []


def _event_root(document):
    root = ET.fromstring(document)
    system = _child(root, "System")
    if _local(root.tag) != "Event" or _child(system, "EventID") is None:
        return None
    return root


def windows_events(text):
    """The Windows event XML documents in text, or [] if it isn't Windows event XML."""
    documents = _documents(text)
    roots = [_event_root(d) for d in documents]
    return documents if roots and all(r is not None for r in roots) else []


def is_windows_event_xml(text):
    return bool(windows_events(text))


def _text(element):
    return "".join(element.itertext()).strip() if element is not None else ""


def extract(document):
    """(windows.* fields, rendered message or None) from one event's XML."""
    root = _event_root(document)
    system = _child(root, "System")
    fields = {}
    for name, element_name, attribute in SYSTEM_PROPERTIES:
        element = _child(system, element_name)
        if element is None:
            continue
        value = element.get(attribute) if attribute else _text(element)
        if value is not None:
            fields[f"windows.{name}"] = value
    event_data = _child(root, "EventData")
    for data in event_data if event_data is not None else []:
        if _local(data.tag) == "Data" and data.get("Name"):
            fields[f"windows.EventData.{data.get('Name')}"] = _text(data)
    # The Windows Event API renders UserData too; its values are sent as windows.EventData.<name>.
    user_data = _child(root, "UserData")
    for container in user_data if user_data is not None else []:
        for item in container:
            if len(item) == 0:
                fields[f"windows.EventData.{_local(item.tag)}"] = _text(item)
    message = _text(_child(_child(root, "RenderingInfo"), "Message")) or None
    template = MESSAGE_TEMPLATES.get((fields.get("windows.Provider"), fields.get("windows.EventID")))
    if message is None and template:
        values = {k.split(".", 2)[2]: v for k, v in fields.items() if k.startswith("windows.EventData.")}
        try:
            message = template.format(**values)
        except KeyError:
            message = None
    return fields, message


def _epoch(system_time):
    try:
        return round(datetime.fromisoformat(system_time.replace("Z", "+00:00")).timestamp(), 3)
    except (AttributeError, ValueError):
        return None


def collect_metadata(document, config, now):
    """The @collect.* fields the collector adds to every Windows event."""
    root = _event_root(document)
    system = _child(root, "System")
    local = now.astimezone()
    offset = local.strftime("%z")
    return {
        # "The computer name where the event was generated."
        "@collect.host": _text(_child(system, "Computer")) or socket.gethostname(),
        "@collect.id": config["collector_id"],
        "@collect.source_name": config["source_name"],
        "@collect.source_type": SOURCE_TYPE,
        # "Time of collection." The format isn't documented; epoch milliseconds are used.
        "@collect.timestamp": str(int(now.timestamp() * 1000)),
        # "Timezone of collection time (for example, CEST)."
        "@collect.timezone": local.tzname() or "UTC",
        # "The UTC timezone offset", for findTimestamp(timezoneField=...): written as +HH:MM.
        "@collect.timezone_offset": f"{offset[:3]}:{offset[3:]}" if offset else "+00:00",
        "@collect.channel": _text(_child(system, "Channel")),
    }


def collected_event(document, config, now=None):
    """(rawstring, fields, event time in epoch seconds or None) for one event, per the collector format."""
    now = now or datetime.now(timezone.utc)
    windows_fields, message = extract(document)
    fields = collect_metadata(document, config, now)
    fmt = config["format"]
    if fmt in ("renderFieldsWithXML", "renderFieldsOnly"):
        # The message goes in @rawstring; if it can't be rendered, the collector sends the raw XML.
        rawstring = message or document
        fields.update(windows_fields)
        if fmt == "renderFieldsWithXML":
            fields["windows.XML"] = document
    elif fmt == "xmlWithMessage":
        rawstring = document
        if message:
            fields["windows.Message"] = message
    else:  # xmlOnly: the XML in @rawstring and no windows.* fields.
        rawstring = document
    return rawstring, fields, _epoch(windows_fields.get("windows.TimeCreated"))


class CollectedEvent(str):
    """A collected event's @rawstring, carrying the fields the collector sends with it."""

    def __new__(cls, rawstring, fields):
        event = super().__new__(cls, rawstring)
        event.fields = fields
        return event


def collected_events(text, config, now=None):
    """CollectedEvents for Windows event XML, or [] if text isn't Windows event XML."""
    if not config:
        return []
    events = []
    for document in windows_events(text):
        rawstring, fields, _ = collected_event(document, config, now)
        events.append(CollectedEvent(rawstring, fields))
    return events


def hec_body(text, config, now=None):
    """The HEC event endpoint body: one JSON object per event, with the collector's fields."""
    lines = []
    for document in windows_events(text):
        rawstring, fields, event_time = collected_event(document, config, now)
        payload = {"event": rawstring, "fields": fields}
        if event_time is not None:
            payload = {"time": event_time, **payload}
        lines.append(json.dumps(payload))
    return "\n".join(lines)


def parse_config(value):
    """Validate the page's collector settings. Returns a config dict, or None when it is off.

    Raises ValueError for settings that can't be used.
    """
    if not isinstance(value, dict) or value.get("enabled") is not True:
        return None
    fmt = value.get("format") or DEFAULT_FORMAT
    if fmt not in FORMATS:
        raise ValueError("Unknown Falcon LogScale Collector format.")
    source_name = value.get("source_name") or DEFAULT_SOURCE_NAME
    if not isinstance(source_name, str) or len(source_name) > MAX_SOURCE_NAME or not _SOURCE_NAME.match(source_name):
        raise ValueError("The collector source name can use letters, digits, '_', '.' and '-', up to 80 characters.")
    return {"format": fmt, "source_name": source_name, "collector_id": collector_id()}
