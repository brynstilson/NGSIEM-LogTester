"""Falcon LogScale Collector simulation for Windows events."""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rules import events_of, raw_of
from sample_events import render_sample
from simulation import Simulation
from windows_collector import (FORMATS, CollectedEvent, collected_event, collector_id, hec_body,
                               is_windows_event_xml, parse_config)

NOW = datetime(2026, 12, 8, 19, 0, 0, tzinfo=timezone.utc)
CONFIG = parse_config({"enabled": True})
LOGON = (
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
    "<Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/>"
    "<EventID>4625</EventID><Version>0</Version><Level>0</Level><Task>12544</Task><Opcode>0</Opcode>"
    "<Keywords>0x8010000000000000</Keywords><TimeCreated SystemTime='2026-12-08T18:59:30.250Z'/>"
    "<EventRecordID>42</EventRecordID><Correlation/><Execution ProcessID='812' ThreadID='900'/>"
    "<Channel>Security</Channel><Computer>DC01.example.com</Computer><Security/></System>"
    "<EventData><Data Name='TargetUserName'>alice</Data><Data Name='LogonType'>3</Data></EventData>"
    "<RenderingInfo Culture='en-US'><Message>An account failed to log on.</Message></RenderingInfo></Event>"
)


def with_format(fmt):
    return {**CONFIG, "format": fmt}


def test_settings_are_off_unless_enabled_and_validated():
    assert parse_config(None) is None
    assert parse_config({"enabled": False}) is None
    assert parse_config({"enabled": "yes"}) is None
    assert CONFIG == {"format": "renderFieldsWithXML", "source_name": "windows_events", "collector_id": collector_id()}
    with pytest.raises(ValueError):
        parse_config({"enabled": True, "format": "csv"})
    for bad in ("has space", "x" * 81, "semi;colon", 5):
        with pytest.raises(ValueError):
            parse_config({"enabled": True, "source_name": bad})


def test_the_collector_id_is_stable():
    assert collector_id() == collector_id()


@pytest.mark.parametrize("text, expected", [
    (LOGON, True),
    (render_sample("windows-system"), True),
    (LOGON + "\n" + LOGON, True),
    ('{"EventID": 4625}', False),
    ("<Event><NoSystem/></Event>", False),
    ("<Other><System><EventID>1</EventID></System></Other>", False),
    ("<Event><System><EventID>1</EventID>", False),
    ("Nov 05 17:13:02 host syslog line", False),
])
def test_windows_event_xml_is_recognised(text, expected):
    assert is_windows_event_xml(text) is expected


def test_every_event_carries_the_collect_metadata():
    for fmt in FORMATS:
        _, fields, _ = collected_event(LOGON, with_format(fmt), NOW)
        assert fields["@collect.host"] == "DC01.example.com"
        assert fields["@collect.id"] == collector_id()
        assert fields["@collect.source_name"] == "windows_events"
        assert fields["@collect.source_type"] == "wineventlog"
        assert fields["@collect.channel"] == "Security"
        assert fields["@collect.timestamp"] == str(int(NOW.timestamp() * 1000))
        assert fields["@collect.timezone"] and fields["@collect.timezone_offset"][0] in "+-"


def test_render_fields_with_xml_is_the_message_plus_windows_fields_and_xml():
    rawstring, fields, event_time = collected_event(LOGON, CONFIG, NOW)
    assert rawstring == "An account failed to log on."
    assert fields["windows.EventID"] == "4625"
    assert fields["windows.Provider"] == "Microsoft-Windows-Security-Auditing"
    assert fields["windows.TimeCreated"] == "2026-12-08T18:59:30.250Z"
    assert fields["windows.ProcessID"] == "812"
    assert fields["windows.Computer"] == "DC01.example.com"
    assert fields["windows.EventData.TargetUserName"] == "alice"
    assert fields["windows.EventData.LogonType"] == "3"
    assert fields["windows.XML"] == LOGON
    assert event_time == datetime(2026, 12, 8, 18, 59, 30, 250000, tzinfo=timezone.utc).timestamp()


def test_render_fields_only_leaves_out_the_xml():
    rawstring, fields, _ = collected_event(LOGON, with_format("renderFieldsOnly"), NOW)
    assert rawstring == "An account failed to log on."
    assert "windows.XML" not in fields and fields["windows.EventID"] == "4625"


def test_xml_only_sends_the_xml_and_no_windows_fields():
    rawstring, fields, _ = collected_event(LOGON, with_format("xmlOnly"), NOW)
    assert rawstring == LOGON
    assert not [k for k in fields if k.startswith("windows.")]


def test_xml_with_message_adds_only_the_message():
    rawstring, fields, _ = collected_event(LOGON, with_format("xmlWithMessage"), NOW)
    assert rawstring == LOGON
    assert [k for k in fields if k.startswith("windows.")] == ["windows.Message"]
    assert fields["windows.Message"] == "An account failed to log on."


def test_a_message_that_cant_be_rendered_falls_back_to_the_xml():
    xml = LOGON.replace("<RenderingInfo Culture='en-US'><Message>An account failed to log on.</Message></RenderingInfo>", "")
    rawstring, fields, _ = collected_event(xml, CONFIG, NOW)
    assert rawstring == xml and fields["windows.EventID"] == "4625"


def test_the_built_in_sample_gets_its_documented_message():
    rawstring, _, _ = collected_event(render_sample("windows-system"), CONFIG, NOW)
    assert rawstring == "The NGSIEM-LogTester-TEST Service service entered the running state."


def test_user_data_is_sent_as_event_data():
    xml = ("<Event><System><Provider Name='Microsoft-Windows-Eventlog'/><EventID>1102</EventID>"
           "<Channel>Security</Channel><Computer>H1</Computer></System><UserData>"
           "<LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>"
           "<SubjectUserName>bob</SubjectUserName><SubjectDomainName>CORP</SubjectDomainName>"
           "</LogFileCleared></UserData></Event>")
    _, fields, _ = collected_event(xml, CONFIG, NOW)
    assert fields["windows.EventData.SubjectUserName"] == "bob"
    assert fields["windows.EventData.SubjectDomainName"] == "CORP"


def test_hec_body_is_one_object_per_event_with_fields():
    lines = hec_body(LOGON + "\n" + LOGON, CONFIG, NOW).splitlines()
    assert len(lines) == 2
    payload = json.loads(lines[0])
    assert set(payload) == {"time", "event", "fields"}
    assert payload["event"] == "An account failed to log on."
    assert payload["fields"]["@collect.channel"] == "Security"


def test_events_of_carries_the_fields_and_the_simulator_sees_them():
    events = events_of(LOGON, "raw", CONFIG)
    assert len(events) == 1 and isinstance(events[0], CollectedEvent)
    assert events[0] == "An account failed to log on." and events[0].fields["windows.EventID"] == "4625"
    assert raw_of(events[0]).fields is events[0].fields
    # Without the collector, the XML is a plain text event as before.
    assert events_of(LOGON, "raw") == [LOGON]

    class Store:
        def get(self, name):
            return {"name": name, "version": 1, "tag_fields": [], "script":
                    'case { @collect.source_type=wineventlog | event.code := windows.EventID; * | dropEvent() }'}

    simulation = Simulation(Store())
    result = simulation.run("windows", events[0])
    assert not result.dropped and result.fields["event.code"] == "4625"
    assert simulation.run("windows", LOGON).dropped  # The same parser drops it without the collector.
