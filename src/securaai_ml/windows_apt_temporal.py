from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass
from pathlib import Path

import pandas as pd

from .schema import LABEL_COLUMNS


AUTH_EVENT_TYPES = {
    "4624": "LOGIN_SUCCESS",
    "4625": "LOGIN_FAILURE",
    "4648": "LOGIN_SUCCESS",
    "4672": "PRIVILEGED_LOGIN",
    "4768": "LOGIN_SUCCESS",
    "4769": "LOGIN_SUCCESS",
    "4771": "LOGIN_FAILURE",
    "4776": "LOGIN_FAILURE",
}

SOURCE_COLUMNS = (
    "_source.@timestamp",
    "_source.data.win.system.systemTime",
    "_source.agent.name",
    "_source.data.win.system.computer",
    "_source.data.win.system.eventID",
    "_source.data.win.system.providerName",
    "_source.data.win.system.channel",
    "_source.data.win.system.severityValue",
    "_source.decoder.name",
    "_source.location",
    "_source.input.type",
    "_source.data.win.eventdata.targetUserName",
    "_source.data.win.eventdata.user",
    "_source.data.win.eventdata.sourceIp",
    "_source.data.win.eventdata.ipAddress",
    "_source.data.win.eventdata.destinationIp",
    "_source.data.win.eventdata.sourcePort",
    "_source.data.win.eventdata.destinationPort",
    "_source.data.win.eventdata.protocol",
    "_source.data.win.eventdata.status",
    "_source.data.win.eventdata.subStatus",
    "_source.data.win.eventdata.logonType",
    "_source.data.win.eventdata.authenticationPackageName",
    "_source.data.win.eventdata.integrityLevel",
    "_source.data.win.eventdata.image",
    "_source.data.win.eventdata.parentImage",
    "_source.data.win.eventdata.commandLine",
    "_source.data.win.eventdata.parentCommandLine",
    "_source.data.win.eventdata.targetFilename",
    "_source.data.win.eventdata.hashes",
) + LABEL_COLUMNS


@dataclass
class WindowsAptAudit:
    source: str
    version: str
    doi: str
    license: str
    discovered_files: list[str]
    included_files: list[str]
    unreadable_files: list[dict[str, str]]
    sha256: dict[str, str]
    raw_rows: int
    selected_rows: int
    label_counts: dict[str, int]
    split_counts: dict[str, int]
    collection_dates: dict[str, str]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _clean(frame: pd.DataFrame, name: str) -> pd.Series:
    if name not in frame:
        return pd.Series("", index=frame.index, dtype="object")
    return frame[name].fillna("").astype(str).str.strip()


def _first(frame: pd.DataFrame, names: tuple[str, ...]) -> pd.Series:
    output = pd.Series("", index=frame.index, dtype="object")
    for name in names:
        candidate = _clean(frame, name)
        output = output.mask(output.eq(""), candidate)
    return output


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _event_ids(frame: pd.DataFrame) -> pd.Series:
    return _clean(frame, "_source.data.win.system.eventID").str.replace(
        r"\.0$", "", regex=True
    ).mask(lambda values: values.eq(""), "missing")


def _target(frame: pd.DataFrame) -> pd.Series:
    tagged = pd.Series(False, index=frame.index)
    for column in LABEL_COLUMNS:
        tagged |= _clean(frame, column).ne("")
    return tagged


def map_windows_apt_chunk(frame: pd.DataFrame, source_file: str, row_offset: int) -> pd.DataFrame:
    """Map raw Windows-APT rows to the temporal candidate's canonical event contract."""
    event_id = _event_ids(frame)
    timestamps = pd.to_datetime(
        _first(frame, ("_source.data.win.system.systemTime", "_source.@timestamp")),
        errors="coerce", utc=True, format="mixed",
    )
    valid = timestamps.notna()
    frame = frame.loc[valid].copy()
    event_id = event_id.loc[valid]
    timestamps = timestamps.loc[valid]
    agent = _first(frame, ("_source.agent.name", "_source.data.win.system.computer"))
    computer = _first(frame, ("_source.data.win.system.computer", "_source.agent.name"))
    account = _first(frame, (
        "_source.data.win.eventdata.targetUserName", "_source.data.win.eventdata.user",
    ))
    source_ip = _first(frame, (
        "_source.data.win.eventdata.sourceIp", "_source.data.win.eventdata.ipAddress",
    ))
    date = timestamps.dt.strftime("%Y-%m-%d")
    session = (
        "windows-apt-2025|" + source_file + "|" + date + "|"
        + agent.mask(agent.eq(""), "missing-agent") + "|"
        + computer.mask(computer.eq(""), "missing-host")
    )
    row_numbers = pd.Series(range(row_offset, row_offset + len(valid)), index=valid.index).loc[valid]

    output = pd.DataFrame(index=frame.index)
    output["scenario_id"] = session
    output["scenario"] = "WINDOWS_APT_2025_OPEN"
    output["event_index"] = row_numbers.astype(int)
    output["ground_truth_source"] = "WINDOWS_APT_2025_MITRE_EXPERIMENTAL_LABEL"
    output["external_event_id"] = source_file + ":" + row_numbers.astype(str)
    output["occurred_at"] = timestamps.dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    output["source_name"] = "Windows-APT 2025 v4"
    output["agent_name"] = agent
    output["account_identifier"] = account
    output["event_family"] = event_id.map(
        lambda value: "AUTHENTICATION" if value in AUTH_EVENT_TYPES else "WINDOWS_ENDPOINT"
    )
    output["event_type"] = event_id.map(
        lambda value: AUTH_EVENT_TYPES.get(value, f"WINDOWS_EVENT_{value}")
    )
    output["event_id"] = event_id
    mapping = {
        "provider_name": "_source.data.win.system.providerName",
        "channel": "_source.data.win.system.channel",
        "severity_value": "_source.data.win.system.severityValue",
        "decoder": "_source.decoder.name",
        "location": "_source.location",
        "input_type": "_source.input.type",
        "logon_type": "_source.data.win.eventdata.logonType",
        "authentication_package": "_source.data.win.eventdata.authenticationPackageName",
        "integrity_level": "_source.data.win.eventdata.integrityLevel",
        "process_path": "_source.data.win.eventdata.image",
        "parent_process_path": "_source.data.win.eventdata.parentImage",
        "source_port": "_source.data.win.eventdata.sourcePort",
        "destination_ip": "_source.data.win.eventdata.destinationIp",
        "destination_port": "_source.data.win.eventdata.destinationPort",
        "protocol": "_source.data.win.eventdata.protocol",
        "status": "_source.data.win.eventdata.status",
        "sub_status": "_source.data.win.eventdata.subStatus",
    }
    for destination, source in mapping.items():
        output[destination] = _clean(frame, source)
    output["source_ip"] = source_ip
    for destination, source in {
        "command_line_present": "_source.data.win.eventdata.commandLine",
        "parent_command_line_present": "_source.data.win.eventdata.parentCommandLine",
        "target_file_present": "_source.data.win.eventdata.targetFilename",
        "hashes_present": "_source.data.win.eventdata.hashes",
    }.items():
        output[destination] = _clean(frame, source).ne("").map({True: "true", False: "false"})
    output["reviewer_label"] = _target(frame).map(
        {True: "MALICIOUS_APT", False: "BENIGN"}
    )
    output["include_for_training"] = "true"
    output["review_notes"] = "MITRE-derived experimental label from Windows-APT 2025"
    output["collection_date"] = date
    return output.reset_index(drop=True)


def _assign_temporal_splits(frame: pd.DataFrame) -> pd.DataFrame:
    counts = frame.groupby("collection_date", sort=True).size()
    if len(counts) < 5:
        raise ValueError("Windows-APT needs at least five collection dates")
    cumulative = counts.cumsum().to_numpy()
    total = int(counts.sum())
    import numpy as np
    first = int(np.argmin(np.abs(cumulative - total * 0.60))) + 1
    second = int(np.argmin(np.abs(cumulative - total * 0.80))) + 1
    first = min(max(first, 1), len(counts) - 2)
    second = min(max(second, first + 1), len(counts) - 1)
    date_split = {
        **{date: "TRAIN" for date in counts.index[:first]},
        **{date: "VALIDATION" for date in counts.index[first:second]},
        **{date: "TEST" for date in counts.index[second:]},
    }
    output = frame.copy()
    output["session_split"] = output["collection_date"].map(date_split)
    return output


def _split_idle_sessions(frame: pd.DataFrame, idle_seconds: int = 1_800) -> pd.DataFrame:
    """Split host/day streams at idle gaps while retaining every event in a session."""
    output = frame.sort_values(["scenario_id", "occurred_at", "external_event_id"]).copy()
    timestamp = pd.to_datetime(output["occurred_at"], utc=True, format="mixed")
    gap = timestamp.groupby(output["scenario_id"]).diff().dt.total_seconds()
    boundary = gap.isna() | gap.gt(idle_seconds)
    segment = boundary.groupby(output["scenario_id"]).cumsum().astype(int)
    output["scenario_id"] = output["scenario_id"] + "|idle-" + segment.astype(str)
    output["event_index"] = output.groupby("scenario_id", sort=False).cumcount()
    return output.reset_index(drop=True)


def _session_cap(frame: pd.DataFrame, max_rows_per_split: int, seed: int) -> pd.DataFrame:
    """Select complete sessions; never sample isolated rows from a temporal stream."""
    selected_sessions: list[str] = []
    for split, split_frame in frame.groupby("session_split", sort=True):
        sessions = (
            split_frame.groupby("scenario_id")
            .agg(rows=("scenario_id", "size"), labels=("reviewer_label", "nunique"))
            .sample(frac=1.0, random_state=seed)
        )
        used = 0
        chosen: list[str] = []
        for session_id, row in sessions.iterrows():
            rows = int(row["rows"])
            if chosen and used + rows > max_rows_per_split:
                continue
            chosen.append(str(session_id))
            used += rows
            if used >= max_rows_per_split:
                break
        selected_sessions.extend(chosen)
    selected = frame[frame["scenario_id"].isin(selected_sessions)].copy()
    return selected.sort_values(["occurred_at", "external_event_id"]).reset_index(drop=True)


def load_windows_apt_temporal(
    raw_dir: Path,
    *,
    max_rows_per_label_split: int = 2_500,
    chunksize: int = 50_000,
    seed: int = 42,
) -> tuple[pd.DataFrame, WindowsAptAudit]:
    """Load an auditable, source-balanced Windows-APT subset for temporal v9."""
    files = sorted(raw_dir.glob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No Windows-APT CSV files found under {raw_dir}")
    included: list[str] = []
    unreadable: list[dict[str, str]] = []
    checksums: dict[str, str] = {}
    frames: list[pd.DataFrame] = []
    raw_rows = 0
    for path in files:
        try:
            header = pd.read_csv(path, nrows=0, encoding="utf-8-sig").columns
            usecols = [column for column in SOURCE_COLUMNS if column in header]
            offset = 0
            file_frames = []
            for chunk in pd.read_csv(
                path, usecols=usecols, chunksize=chunksize,
                low_memory=False, encoding="utf-8-sig",
            ):
                file_frames.append(map_windows_apt_chunk(chunk, path.name, offset))
                offset += len(chunk)
            included.append(path.name)
            checksums[path.name] = _sha256(path)
            raw_rows += offset
            frames.extend(file_frames)
        except OSError as error:
            unreadable.append({"file": path.name, "reason": str(error)})
    if not frames:
        raise RuntimeError("No readable Windows-APT rows were available")
    combined = pd.concat(frames, ignore_index=True)
    combined = _split_idle_sessions(combined)
    combined = _assign_temporal_splits(combined)
    selected = _session_cap(combined, max_rows_per_label_split * 2, seed)
    selected["selected_for_v9"] = True
    if any(group["reviewer_label"].nunique() != 2 for _, group in selected.groupby("session_split")):
        raise RuntimeError("Every Windows-APT split must contain both labels")
    audit = WindowsAptAudit(
        source="Windows-APT 2025",
        version="v4",
        doi="10.17632/b8fmtzvpy8.4",
        license="CC BY 4.0",
        discovered_files=[path.name for path in files],
        included_files=included,
        unreadable_files=unreadable,
        sha256=checksums,
        raw_rows=raw_rows,
        selected_rows=len(selected),
        label_counts={str(key): int(value) for key, value in selected["reviewer_label"].value_counts().items()},
        split_counts={str(key): int(value) for key, value in selected["session_split"].value_counts().items()},
        collection_dates={
            split: ",".join(sorted(group["collection_date"].unique()))
            for split, group in selected.groupby("session_split")
        },
    )
    # Sessions are selected as complete units, so rolling features can be built
    # without silently removing history from inside a chosen stream.
    return selected.drop(columns=["collection_date"]), audit
