# -*- coding: utf-8 -*-

import json
import time
from dataclasses import dataclass
from pathlib import Path
from subprocess import CalledProcessError, run

from albert import *

md_iid = "5.0"
md_version = "3.2.5"
md_name = "Bitwarden"
md_description = "'rbw' wrapper extension"
md_license = "MIT"
md_url = "https://github.com/albertlauncher/albert-plugin-python-bitwarden"
md_readme_url = "https://github.com/albertlauncher/albert-plugin-python-bitwarden/blob/main/README.md"
md_authors = ["@ovitor", "@davroid", "@ManuelSchneid3r", "@bergercookie"]
md_bin_dependencies = ["rbw"]
md_maintainers = ["@poettig"]

MAX_MINUTES_CACHE_TIMEOUT = 60
DEFAULT_MINUTE_CACHE_TIMEOUT = 5
# Entries are scanned for their fields (one `rbw get --raw` each) in batches of this size,
# so that only the entries Albert actually displays get scanned.
SCAN_BATCH_SIZE = 10
# Entry data keys that already have a dedicated action or hold no copyable value.
SKIPPED_DATA_KEYS = {"username", "password", "totp"}


@dataclass(frozen=True)
class ConfigKeys:
    CACHE_TIMEOUT = "cache_timeout"


class Plugin(PluginInstance, GeneratorQueryHandler):
    _cached_items = None
    _last_fetch_time = 0

    def __init__(self):
        PluginInstance.__init__(self)
        GeneratorQueryHandler.__init__(self)

        # rbw id -> (has_totp, list of (label, selector)). Only whether a TOTP secret
        # exists and the location of each field are cached, never a value: values are
        # read from rbw again when copied.
        self._field_cache = {}

        self.cache_timeout = (
            self.readConfig(ConfigKeys.CACHE_TIMEOUT, int)
            or DEFAULT_MINUTE_CACHE_TIMEOUT
        )

    def defaultTrigger(self):
        return "bw "

    @property
    def cache_timeout(self):
        return int(self._cache_timeout / 60)

    @cache_timeout.setter
    def cache_timeout(self, value):
        self._cache_timeout = int(value * 60)
        self.writeConfig(ConfigKeys.CACHE_TIMEOUT, value)

    @staticmethod
    def makeIcon():
        return Icon.image(Path(__file__).parent / "bw.svg")

    def configWidget(self):
        return [
            {
                "type": "label",
                "text": "Cache (result of `rbw list`) duration",
            },
            {
                "type": "spinbox",
                "property": ConfigKeys.CACHE_TIMEOUT,
                "label": f"Minutes: (max: {MAX_MINUTES_CACHE_TIMEOUT}, disable: 0)",
                "widget_properties": {"maximum": MAX_MINUTES_CACHE_TIMEOUT},
            },
        ]

    def items(self, ctx):
        results = []
        if ctx.query.strip().lower() == "sync":
            results.append(
                StandardItem(
                    id="sync",
                    text="Sync Bitwarden Vault",
                    icon_factory=self.makeIcon,
                    actions=[
                        Action(
                            id="sync",
                            text="Syncing Bitwarden Vault",
                            callable=lambda: self._sync_vault(),
                        )
                    ],
                )
            )

        try:
            entries = self._filter_items(ctx.query)
        except (CalledProcessError, OSError) as err:
            detail = getattr(err, "stderr", None) or str(err)
            if isinstance(detail, bytes):
                detail = detail.decode("utf-8", "replace")
            warning(f"Could not read Bitwarden entries: {' '.join(detail.split())}")
            results.append(
                StandardItem(
                    id="bitwarden-error",
                    text="Could not read Bitwarden entries",
                    subtext="Is the vault locked? See the Albert log for details",
                    icon_factory=self.makeIcon,
                    actions=[],
                )
            )
            yield results
            return

        for start in range(0, len(entries), SCAN_BATCH_SIZE):
            for p in entries[start : start + SCAN_BATCH_SIZE]:
                if not ctx.isValid:
                    return
                results.append(self._make_item(p))
            yield results
            results = []

        if results:
            yield results

    def _make_item(self, p):
        has_totp, fields = self._get_fields(p["id"])

        actions = [
            Action(
                id="copy",
                text="Copy password to clipboard",
                callable=lambda item=p: self._password_to_clipboard(item),
            ),
        ]

        if has_totp:
            actions.append(
                Action(
                    id="copy-auth",
                    text="Copy auth code to clipboard",
                    callable=lambda item=p: self._code_to_clipboard(item),
                )
            )

        actions.append(
            Action(
                id="copy-username",
                text="Copy username to clipboard",
                callable=lambda username=p["user"]: setClipboardText(text=username),
            )
        )

        actions.append(
            Action(
                id="copy-name",
                text="Copy entry name to clipboard",
                callable=lambda name=p["path"]: setClipboardText(text=name),
            )
        )

        for index, (label, selector) in enumerate(fields):
            actions.append(
                Action(
                    id=f"copy-field-{index}",
                    text=f"Copy {label} to clipboard",
                    callable=lambda item=p, sel=selector: self._field_to_clipboard(item, sel),
                )
            )

        actions.append(
            Action(
                id="edit",
                text="Edit entry in terminal",
                callable=lambda item=p: self._edit_entry(item),
            )
        )

        return StandardItem(
            id=p["id"],
            text=p["path"],
            subtext=p["user"],
            icon_factory=self.makeIcon,
            actions=actions,
        )

    @staticmethod
    def _get_raw_entry(rbw_id):
        return json.loads(
            run(
                ["rbw", "get", "--raw", rbw_id],
                capture_output=True,
                encoding="utf-8",
                check=True,
            ).stdout
        )

    def _get_fields(self, rbw_id):
        """Return (has_totp, fields) for an entry, see `_has_totp` and `_scan_fields`.

        If the entry cannot be read, the auth code action is kept (rbw reports the
        error when it is used) and no extra fields are offered.
        """
        if rbw_id not in self._field_cache:
            try:
                entry = self._get_raw_entry(rbw_id)
            except (CalledProcessError, OSError, ValueError) as err:
                warning(f"Could not scan the fields of Bitwarden entry {rbw_id}: {err}")
                return True, []
            self._field_cache[rbw_id] = (self._has_totp(entry), self._scan_fields(entry))
        return self._field_cache[rbw_id]

    @staticmethod
    def _has_totp(entry):
        """Whether an entry (`rbw get --raw` output) has a TOTP secret to make codes from.

        >>> Plugin._has_totp({"data": {"totp": "otpauth://totp/x?secret=ABC"}})
        True
        >>> [Plugin._has_totp(e) for e in [{"data": {"totp": None}}, {"data": {"totp": ""}},
        ...                                {"data": {"number": "1"}}, {"data": None}, {}]]
        [False, False, False, False, False]
        """
        data = entry.get("data")
        return isinstance(data, dict) and bool(data.get("totp"))

    @staticmethod
    def _scan_fields(entry):
        """Return (label, selector) for every non-empty copyable value of an entry.

        The selector locates the value in the output of `rbw get --raw`, see
        `_select_field`. Covers the per-type data (card, identity, SSH key, ...),
        login URIs, custom fields and notes.

        >>> Plugin._scan_fields({
        ...     "data": {"username": "u", "password": "p", "totp": None,
        ...              "uris": [{"uri": "a.com", "match_type": None}, {"uri": "b.com"}],
        ...              "cardholder_name": "Jo", "code": ""},
        ...     "fields": [{"name": "PIN", "value": "1234"}, {"name": "empty", "value": None}],
        ...     "notes": "hello",
        ... })  # doctest: +NORMALIZE_WHITESPACE
        [('cardholder name', ('data', 'cardholder_name')),
         ('URI 1', ('uris', 0)), ('URI 2', ('uris', 1)),
         ('field "PIN"', ('fields', 0)), ('notes', ('notes',))]
        """
        fields = []

        data = entry.get("data") or {}
        if isinstance(data, dict):
            for key, value in data.items():
                if key in SKIPPED_DATA_KEYS or key == "uris":
                    continue
                if isinstance(value, (str, int)) and str(value):
                    fields.append((key.replace("_", " "), ("data", key)))

            uris = [u for u in data.get("uris") or [] if isinstance(u, dict)]
            for index, uri in enumerate(uris):
                if uri.get("uri"):
                    label = "URI" if len(uris) == 1 else f"URI {index + 1}"
                    fields.append((label, ("uris", index)))

        for index, field in enumerate(entry.get("fields") or []):
            if isinstance(field, dict) and field.get("value"):
                name = field.get("name") or f"#{index + 1}"
                fields.append((f'field "{name}"', ("fields", index)))

        if entry.get("notes"):
            fields.append(("notes", ("notes",)))

        return fields

    @staticmethod
    def _select_field(entry, selector):
        """Return the value that `_scan_fields` located with `selector`.

        >>> entry = {"data": {"number": 42, "uris": [{"uri": "a.com"}]},
        ...          "fields": [{"name": "PIN", "value": "1234"}], "notes": "n"}
        >>> [Plugin._select_field(entry, s)
        ...  for s in [("data", "number"), ("uris", 0), ("fields", 0), ("notes",)]]
        ['42', 'a.com', '1234', 'n']
        """
        kind = selector[0]
        if kind == "data":
            value = entry["data"][selector[1]]
        elif kind == "uris":
            value = entry["data"]["uris"][selector[1]]["uri"]
        elif kind == "fields":
            value = entry["fields"][selector[1]]["value"]
        else:
            value = entry["notes"]
        return str(value)

    def _field_to_clipboard(self, item, selector):
        try:
            value = self._select_field(self._get_raw_entry(item["id"]), selector)
        except (CalledProcessError, OSError, ValueError, LookupError, TypeError) as err:
            warning(f"Could not copy field of Bitwarden entry {item['path']}: {err}")
            return
        setClipboardText(text=value)

    def _get_items(self):
        not_first_time = self._cached_items is not None

        time_passed = time.time() - self._last_fetch_time
        is_chache_fresh = time_passed < self._cache_timeout

        if not_first_time and is_chache_fresh:
            return self._cached_items

        field_names = ["id", "name", "user", "folder"]
        raw_items = run(
            ["rbw", "list", "--fields", ",".join(field_names)],
            capture_output=True,
            encoding="utf-8",
            check=True,
        )

        items = []

        for line in raw_items.stdout.splitlines():
            fields = line.split("\t")
            item = dict(zip(field_names, fields))

            if item["folder"]:
                item["path"] = item["folder"] + "/" + item["name"]
            else:
                item["path"] = item["name"]

            items.append(item)

        self._cached_items = items
        self._last_fetch_time = time.time()
        self._field_cache = {}

        return items

    def _filter_items(self, query):
        passwords = self._get_items() or []
        search_fields = ["path", "user"]
        # Use a set for faster membership tests
        words = set(query.strip().lower().split())

        filtered_passwords = []

        for p in passwords:
            match_all_words_with_any_field = all(
                any(word in p[field].lower() for field in search_fields)
                for word in words
            )

            if match_all_words_with_any_field:
                filtered_passwords.append(p)

        return filtered_passwords

    def _sync_vault(self):
        run(["rbw", "sync"], check=True)

        self._cached_items = None
        self._last_fetch_time = 0
        self._field_cache = {}

    @staticmethod
    def _password_to_clipboard(item):
        rbw_id = item["id"]

        password = run(
            ["rbw", "get", rbw_id], capture_output=True, encoding="utf-8", check=True
        ).stdout.strip()

        setClipboardText(text=password)

    @staticmethod
    def _code_to_clipboard(item):
        rbw_id = item["id"]

        try:
            code = run(
                ["rbw", "code", rbw_id],
                capture_output=True,
                encoding="utf-8",
                check=True,
            ).stdout.strip()
        except CalledProcessError as err:
            code = run(
                ["echo", err.__str__()],
                capture_output=True,
                encoding="utf-8",
                check=True,
            ).stdout.strip()

        setClipboardText(text=code)

    @staticmethod
    def _edit_entry(item):
        rbw_id = item["id"]

        runTerminal(script=f"rbw edit {rbw_id}")
