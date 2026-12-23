from __future__ import annotations

import json
import plistlib
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from .errors import ErrorCode, UnsupportedSchemaError

ACCOUNT_PAGES_SKIPPED = "account_pages_skipped"
ACCOUNT_PAGES_UNCONFIRMED = "account_pages_unconfirmed"
TRACKING_PATHS = ("/tracking/cgw/follows/user/", "/tracking/watches/user/")


@dataclass(frozen=True)
class LegacyCacheArchive:
    source_id: str
    url: str
    payload: object
    payload_bytes: bytes
    observed_mtime_ns: int


class LegacyCacheNodeLimitError(ValueError):
    pass


def _iter_nested(value: object, *, maximum_nodes: int) -> Iterator[object]:
    stack = [value]
    visited = 0
    while stack:
        current = stack.pop()
        visited += 1
        if visited > maximum_nodes:
            raise LegacyCacheNodeLimitError
        yield current
        if isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def decode_legacy_cache_archive(
    data: bytes,
    *,
    source_id: str,
    observed_mtime_ns: int,
    maximum_nodes: int,
) -> LegacyCacheArchive | None:
    """Decode one extensionless NSKeyedArchiver cached-response envelope."""

    try:
        archive = plistlib.loads(data)
    except (plistlib.InvalidFileException, ValueError, TypeError, OverflowError):
        return None
    if (
        not isinstance(archive, dict)
        or archive.get("$archiver") != "NSKeyedArchiver"
        or not isinstance(archive.get("$objects"), list)
        or not isinstance(archive.get("$top"), dict)
    ):
        return None
    urls: list[str] = []
    payloads: list[tuple[object, bytes]] = []
    for value in _iter_nested(archive, maximum_nodes=maximum_nodes):
        if isinstance(value, str) and value.startswith(("https://", "http://")):
            urls.append(value)
        elif isinstance(value, bytes):
            try:
                payloads.append((json.loads(value), value))
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
                continue
    if len(urls) != 1 or len(payloads) != 1:
        return None
    payload, payload_bytes = payloads[0]
    return LegacyCacheArchive(
        source_id=source_id,
        url=urls[0],
        payload=payload,
        payload_bytes=payload_bytes,
        observed_mtime_ns=observed_mtime_ns,
    )


def _payload_data(payload: object) -> object:
    if isinstance(payload, dict) and "data" in payload:
        return payload.get("data")
    return payload


def _integer(value: object) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _user_id_from_path(path: str) -> str | None:
    match = re.search(r"/user/(\d+)(?:/|$)", path)
    return match.group(1) if match is not None else None


def _personal_account_id(path: str) -> str | None:
    profile_match = re.fullmatch(r"/v2/user/(\d+)(?:/profile)?", path)
    if profile_match is not None:
        return profile_match.group(1)
    if (
        any(marker in path for marker in TRACKING_PATHS)
        or "/lists/cgw/user/" in path
        or path.endswith("/allfollowing")
    ):
        return _user_id_from_path(path)
    return None


def _account_user_ids(archives: Sequence[LegacyCacheArchive]) -> set[str]:
    candidates: set[str] = set()
    for archive in archives:
        candidate = _personal_account_id(urlsplit(archive.url).path)
        if candidate is not None:
            candidates.add(candidate)
    return candidates


def _holds_personal_history(payload: object) -> bool:
    data = _payload_data(payload)
    if isinstance(data, dict):
        return data.get("type") in {"watch", "list"} and bool(
            isinstance(data.get("objects"), list) and data["objects"]
        )
    return isinstance(data, list) and any(
        isinstance(item, dict)
        and (item.get("seen") or item.get("seen_date") or item.get("is_watched"))
        for item in data
    )


def _normalized_personal_time(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if "T" not in raw:
        return None
    normalized = f"{raw[:-1]}+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(timezone.utc)
        else:
            parsed = parsed.replace(tzinfo=timezone.utc)
    except (ValueError, OverflowError):
        return None
    # Midnight marks a date without a time, and sentinel dates <= 1970 do not prove ownership.
    if parsed.year <= 1970 or (parsed.hour == 0 and parsed.minute == 0 and parsed.second == 0):
        return None
    return parsed.replace(microsecond=0).isoformat()


def _personal_times(payload: object) -> set[tuple[str, str]]:
    """Return each tracked title with the exact time that one person watched or followed it."""

    data = _payload_data(payload)
    objects = data.get("objects") if isinstance(data, dict) else None
    records: set[tuple[str, str]] = set()
    for item in objects if isinstance(objects, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("uuid"), str):
            continue
        uuid_value = item["uuid"].strip().casefold()
        if not uuid_value:
            continue
        times = [item.get("watched_at")]
        sorting = item.get("sorting")
        times.extend(
            entry.get("value")
            for entry in (sorting if isinstance(sorting, list) else [])
            if isinstance(entry, dict)
            and entry.get("id") in {"follow_date", "watch_date", "watched_date"}
        )
        for value in times:
            normalized = _normalized_personal_time(value)
            if normalized is not None:
                records.add((uuid_value, normalized))
    return records


def resolve_account(
    archives: Sequence[LegacyCacheArchive],
    database_payloads: Sequence[object],
) -> tuple[str | None, str | None]:
    """Return the account whose personal pages can be used, and what the report must say.

    A page saved from another profile looks like the owner's own page. Only a tracking page that
    shares an exact personal time with the main database proves an account. Other pages are not
    proof, because a friend's profile can carry the viewer's own watch state.
    """

    accounts = _account_user_ids(archives)
    if not accounts:
        return None, None
    own_times = {record for payload in database_payloads for record in _personal_times(payload)}
    proven: set[str] = set()
    for archive in archives:
        path = urlsplit(archive.url).path
        account = _user_id_from_path(path)
        if (
            account is not None
            and any(marker in path for marker in TRACKING_PATHS)
            and not own_times.isdisjoint(_personal_times(archive.payload))
        ):
            proven.add(account)
    if len(proven) == 1:
        return next(iter(proven)), None
    if any(_holds_personal_history(payload) for payload in database_payloads):
        return None, ACCOUNT_PAGES_SKIPPED
    if len(accounts) == 1:
        # Nothing else holds a history, so these pages are the only chance of recovering one.
        return next(iter(accounts)), ACCOUNT_PAGES_UNCONFIRMED
    raise UnsupportedSchemaError(
        "Legacy URL-cache records referenced multiple accounts and were not combined.",
        code=ErrorCode.UNSUPPORTED_SCHEMA_ACCOUNTS,
    )


def _episodes_from_show(
    show: dict[str, Any],
    *,
    include_user_state: bool,
) -> list[dict[str, Any]]:
    show_id = show.get("id", "")
    show_name = show.get("name", "")
    seasons = show.get("seasons")
    if not isinstance(seasons, list):
        return []
    episodes: list[dict[str, Any]] = []
    for season in seasons:
        if not isinstance(season, dict):
            continue
        season_episodes = season.get("episodes")
        if not isinstance(season_episodes, list):
            continue
        for episode in season_episodes:
            if not isinstance(episode, dict):
                continue
            episode_show = episode.get("show")
            if not isinstance(episode_show, dict):
                episode_show = {}
            episode_season = episode.get("season")
            if isinstance(episode_season, dict):
                episode_season = episode_season.get("number")
            if episode_season in (None, ""):
                episode_season = season.get("number", "")
            normalized_episode = {
                "id": episode.get("id", ""),
                "air_date": episode.get("air_date", ""),
                "show": {
                    "id": episode_show.get("id") or show_id,
                    "name": episode_show.get("name") or show_name,
                },
                "season_number": episode_season,
                "number": episode.get("number", ""),
                "name": episode.get("name", ""),
                "seen": "",
                "seen_date": "",
                "is_watched": "",
                "is_special": episode.get("is_special", False),
                "runtime": episode.get("runtime", ""),
            }
            if include_user_state:
                normalized_episode.update(
                    {
                        "seen": episode.get("seen", ""),
                        "seen_date": episode.get("seen_date", ""),
                        "is_watched": episode.get("is_watched", ""),
                    }
                )
            episodes.append(normalized_episode)
    return episodes


def _merge_show_candidates(candidates: Sequence[dict[str, Any]]) -> dict[str, Any]:
    fields = (
        "id",
        "name",
        "country",
        "status",
        "created_at",
        "updated_at",
        "watched_episode_count",
        "aired_episode_count",
    )
    merged: dict[str, Any] = {field: "" for field in fields}
    for candidate in candidates:
        for field in fields:
            value = candidate.get(field)
            if value not in (None, ""):
                merged[field] = value
    return merged


def _series_object(show: dict[str, Any]) -> dict[str, Any]:
    series_id = _integer(show.get("id"))
    watched = _integer(show.get("watched_episode_count"))
    aired = _integer(show.get("aired_episode_count"))
    if watched <= 0:
        user_status = "not_started_yet"
    elif aired > 0 and watched >= aired:
        user_status = "up_to_date"
    else:
        user_status = "continuing"
    status = str(show.get("status") or "")
    return {
        "uuid": f"legacy-tvdb-{series_id}",
        "entity_type": "series",
        "created_at": show.get("created_at", ""),
        "updated_at": show.get("updated_at", ""),
        "filter": [user_status],
        "meta": {
            "id": series_id,
            "name": show.get("name", ""),
            "country": show.get("country", ""),
            "is_ended": status.casefold() in {"ended", "canceled", "cancelled"},
        },
        "watch_status": {
            "watched_episode_count": show.get("watched_episode_count", ""),
            "aired_episode_count": show.get("aired_episode_count", ""),
        },
    }


def normalize_legacy_archives(
    archives: Sequence[LegacyCacheArchive],
    owner_id: str | None,
) -> list[tuple[str, object]]:
    """Convert supported legacy endpoint shapes to the analyzer's in-memory shapes.

    Personal pages are used only for ``owner_id``, which comes from ``resolve_account``.
    """

    ordered = sorted(archives, key=lambda item: (item.observed_mtime_ns, item.source_id))
    normalized: list[tuple[str, object]] = []
    show_candidates: dict[int, list[tuple[str, dict[str, Any]]]] = {}
    episodes: list[tuple[str, dict[str, Any]]] = []

    for archive in ordered:
        path = urlsplit(archive.url).path
        path_user_id = _user_id_from_path(path)
        data = _payload_data(archive.payload)
        if (
            owner_id is not None
            and path_user_id == owner_id
            and any(marker in path for marker in TRACKING_PATHS)
            and isinstance(data, dict)
            and isinstance(data.get("objects"), list)
        ):
            copied_data = dict(data)
            copied_data.setdefault(
                "type",
                "watch" if "/tracking/watches/user/" in path else "list",
            )
            normalized.append((archive.source_id, {"data": copied_data}))

        if (
            owner_id is not None
            and path_user_id == owner_id
            and "/lists/cgw/user/" in path
            and isinstance(data, list)
        ):
            for item in data:
                if (
                    isinstance(item, dict)
                    and item.get("id") in {"favorite-movies", "favorite-series"}
                    and isinstance(item.get("objects"), list)
                ):
                    normalized.append(
                        (
                            archive.source_id,
                            {
                                "data": {
                                    "type": "list",
                                    "id": item.get("id"),
                                    "objects": item["objects"],
                                }
                            },
                        )
                    )

        if (
            owner_id is not None
            and path_user_id == owner_id
            and path.endswith("/allfollowing")
            and isinstance(data, list)
        ):
            for item in data:
                if isinstance(item, dict):
                    show_id = _integer(item.get("id"))
                    if show_id > 0:
                        show_candidates.setdefault(show_id, []).append((archive.source_id, item))

        profile_match = re.fullmatch(r"/v2/user/(\d+)(?:/profile)?", path)
        if (
            owner_id is not None
            and profile_match is not None
            and profile_match.group(1) == owner_id
            and isinstance(data, dict)
            and isinstance(data.get("shows"), list)
        ):
            for item in data["shows"]:
                if not isinstance(item, dict):
                    continue
                show_id = _integer(item.get("id"))
                if show_id <= 0:
                    continue
                show_candidates.setdefault(show_id, []).append((archive.source_id, item))
                episodes.extend(
                    (archive.source_id, episode)
                    for episode in _episodes_from_show(item, include_user_state=True)
                )

        if re.fullmatch(r"/v2/cacheable/show/\d+", path) and isinstance(data, dict):
            show_id = _integer(data.get("id"))
            if show_id > 0:
                show_candidates.setdefault(show_id, []).append((archive.source_id, data))
                episodes.extend(
                    (archive.source_id, episode)
                    for episode in _episodes_from_show(data, include_user_state=False)
                )

    valid_show_ids = {
        _integer(episode.get("show", {}).get("id"))
        for _source_id, episode in episodes
        if isinstance(episode.get("show"), dict)
    }
    valid_show_ids.discard(0)
    series_by_source: dict[str, list[dict[str, Any]]] = {}
    for series_id in sorted(show_candidates):
        if series_id not in valid_show_ids:
            continue
        candidates = show_candidates[series_id]
        source_id = candidates[-1][0]
        series_by_source.setdefault(source_id, []).append(
            _series_object(_merge_show_candidates([item for _source_id, item in candidates]))
        )
    for source_id in sorted(series_by_source):
        normalized.append(
            (source_id, {"data": {"type": "list", "objects": series_by_source[source_id]}})
        )

    episodes_by_source: dict[str, list[dict[str, Any]]] = {}
    for source_id, episode in episodes:
        episodes_by_source.setdefault(source_id, []).append(episode)
    for source_id in sorted(episodes_by_source):
        normalized.append((source_id, {"data": episodes_by_source[source_id]}))
    return normalized
