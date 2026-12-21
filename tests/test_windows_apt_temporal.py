from pathlib import Path

import pandas as pd

from securaai_ml.windows_apt_temporal import map_windows_apt_chunk


def test_maps_windows_apt_without_leaking_mitre_fields():
    raw = pd.DataFrame([
        {
            "_source.data.win.system.systemTime": "2024-12-01T10:00:00Z",
            "_source.agent.name": "host-a",
            "_source.data.win.system.eventID": "4625",
            "_source.data.win.eventdata.targetUserName": "alice",
            "_source.data.win.eventdata.ipAddress": "203.0.113.10",
            "_source.rule.mitre.id": "T1110",
        },
        {
            "_source.data.win.system.systemTime": "2024-12-01T10:00:05Z",
            "_source.agent.name": "host-a",
            "_source.data.win.system.eventID": "4624",
            "_source.data.win.eventdata.targetUserName": "alice",
            "_source.data.win.eventdata.ipAddress": "203.0.113.10",
            "_source.rule.mitre.id": "",
        },
    ])

    mapped = map_windows_apt_chunk(raw, "period.csv", 0)

    assert mapped["event_type"].tolist() == ["LOGIN_FAILURE", "LOGIN_SUCCESS"]
    assert mapped["reviewer_label"].tolist() == ["MALICIOUS_APT", "BENIGN"]
    assert mapped["scenario_id"].nunique() == 1
    assert not any("mitre" in column.lower() for column in mapped.columns)


def test_maps_non_authentication_events_to_endpoint_family():
    raw = pd.DataFrame([{
        "_source.data.win.system.systemTime": "2024-12-01T10:00:00Z",
        "_source.agent.name": "host-a",
        "_source.data.win.system.eventID": "1",
    }])

    mapped = map_windows_apt_chunk(raw, "period.csv", 10)

    assert mapped.loc[0, "event_family"] == "WINDOWS_ENDPOINT"
    assert mapped.loc[0, "event_type"] == "WINDOWS_EVENT_1"
