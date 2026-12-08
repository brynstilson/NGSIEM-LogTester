"""Correlation rules and templates: loading, judging a submission, and building matching logs."""
import copy
import ipaddress
import json
import re
import threading
import time

from cql import FALSE, TRUE, UNKNOWN, Evaluator, parse_rule, tokenize
from falcon_client import FalconError
from field_model import PREFIX, PROFILES, EventView, ParsedView, example_value, profile_for_rule, raw_value_for, text_fields
from sample_events import MARKER, render_sample
from windows_collector import collected_events
from xml_format import is_xml, to_xml

LIKELY, UNCERTAIN, UNLIKELY, NEEDS_EVENTS, NOT_APPLICABLE = (
    "likely", "uncertain", "unlikely", "needs_more_events", "not_applicable",
)
DEFAULT_REFRESH_MINUTES = 15  # RULE_REFRESH_MINUTES: how often configured rules are re-read from the tenant.
TEMPLATE_CACHE_SECONDS = 900  # CrowdStrike's templates change rarely, and loading 1,600 takes a while.


def refresh_minutes_from(value):
    """RULE_REFRESH_MINUTES as whole minutes, 0 meaning off. Raises ValueError for anything else."""
    text = str(value if value is not None else "").strip()
    if not text:
        return DEFAULT_REFRESH_MINUTES
    if not re.fullmatch(r"\d+", text):
        raise ValueError(f"RULE_REFRESH_MINUTES must be a whole number of minutes (0 turns it off), not {text!r}.")
    return int(text)


def _query_of(raw):
    search = raw.get("search") if isinstance(raw.get("search"), dict) else {}
    for value in (search.get("filter"), search.get("query"), raw.get("filter"), raw.get("query"),
                  raw.get("search") if isinstance(raw.get("search"), str) else None):
        if isinstance(value, str) and value.strip():
            return value
    return ""


def _tag(tokens, *names):
    for i, (kind, value) in enumerate(tokens):
        if kind in ("word", "string") and value in names and i + 2 < len(tokens) and tokens[i + 1] in (("op", "="), ("op", "==")):
            return str(tokens[i + 2][1])
    return None


def normalize(raw, source):
    """One rule or template in the shape the app uses, whatever the API returned."""
    query = _query_of(raw)
    tokens = tokenize(query)
    vendor_tag = raw.get("vendor") or _tag(tokens, "#Vendor", "Vendor")
    module = raw.get("product") or _tag(tokens, "#event.module", "event.module")
    sourcetype = _tag(tokens, "@sourcetype")
    if isinstance(vendor_tag, list):
        vendor_tag = None
    parser_key, profile = profile_for_rule(vendor_tag, module, sourcetype)
    listed = [str(v) for v in raw.get("vendors") or [] if v]
    if len(listed) > 1:
        vendor, product = ", ".join(listed), "Multiple sources"
    elif profile:
        vendor, product = profile["display"]
    else:
        vendor = listed[0] if listed else (vendor_tag or "Other").title()
        product = (module or sourcetype or "General").replace("-", " ").title()
    status = str(raw.get("status") or "").lower()
    rule = parse_rule(query)
    return {
        "key": f"{source}:{raw.get('rule_id') or raw.get('id')}",
        "id": raw.get("rule_id") or raw.get("id"),
        "name": raw.get("name") or "Unnamed rule",
        "description": raw.get("description") or "",
        "source": source,
        "enabled": source == "configured" and status in ("active", "enabled"),
        "status": raw.get("status") or ("template" if source == "template" else "unknown"),
        "severity": raw.get("severity"),
        "template_id": raw.get("template_id") if source == "configured" else raw.get("id"),
        "type": raw.get("type") or "",
        "tactic": raw.get("tactic") or "",
        "technique": raw.get("technique") or "",
        "query": query,
        "vendor": vendor,
        "product": product,
        "parser": parser_key,
        "vendor_tag": vendor_tag,
        "module_tag": module,
        "sourcetype": sourcetype,
        "threshold": rule.threshold,
        "endpoint_only": rule.endpoint_only,
        "_rule": rule,
    }


def latest_configured(resources):
    """One entry per rule: the published version, or else the highest version."""
    best = {}
    for raw in resources:
        rule_id = raw.get("rule_id") or raw.get("id")
        rank = (str(raw.get("state") or "").lower() == "published", raw.get("version") or 0)
        if rule_id not in best or rank > best[rule_id][0]:
            best[rule_id] = (rank, raw)
    return [raw for _, raw in best.values()]


class RuleBook:
    """Configured rules and CrowdStrike templates, cached separately.

    Configured rules take one API call. The templates run to well over 1,000 and take many calls,
    so they're only fetched when the operator asks for them.
    """

    def __init__(self, client, refresh_minutes=DEFAULT_REFRESH_MINUTES):
        self.client = client
        self.refresh_minutes = refresh_minutes
        self._cache = {"configured": ([], None, 0), "template": ([], None, 0)}
        self._lock = threading.Lock()
        self.version = 0          # Goes up whenever the configured rules change, so pages know to reload.
        self._fingerprint = None
        self._stop = threading.Event()

    def _max_age(self, source):
        if source == "template":
            return TEMPLATE_CACHE_SECONDS
        # With refreshing off, configured rules are only re-read on request or at submit.
        return self.refresh_minutes * 60 if self.refresh_minutes else float("inf")

    def status(self):
        loaded_at = self._cache["configured"][2]
        return {"version": self.version, "refresh_minutes": self.refresh_minutes,
                "loaded_at": loaded_at or None}

    def start_refresher(self, log_factory):
        """Re-read configured rules every refresh_minutes in the background. Does nothing if that's 0."""
        if not self.refresh_minutes:
            return None

        def run():
            while not self._stop.wait(self.refresh_minutes * 60):
                self._get("configured", log_factory(), refresh=True)

        thread = threading.Thread(target=run, name="rule-refresher", daemon=True)
        thread.start()
        return thread

    def stop_refresher(self):
        self._stop.set()

    def _fetch(self, source, log):
        rules, unreadable = [], []
        fetch = (lambda: latest_configured(self.client.list_correlation_rules(log))) if source == "configured" \
            else (lambda: self.client.list_correlation_rule_templates(log))
        label = "Configured rules" if source == "configured" else "Rule templates"
        try:
            for raw in fetch():
                try:
                    rule = normalize(raw, source)
                except Exception as exc:  # One odd rule mustn't hide all the others.
                    unreadable.append(raw.get("name") or raw.get("id"))
                    log.error(f"Couldn't read {source} rule {raw.get('name') or raw.get('id')}", repr(exc))
                    continue
                if rule["query"]:
                    rules.append(rule)
        except FalconError as exc:
            return [], f"{label}: {exc}"
        error = f"{label}: {len(unreadable)} couldn't be read, such as {unreadable[0]}." if unreadable else None
        return rules, error

    def _get(self, source, log, refresh, max_age=None):
        with self._lock:
            rules, error, loaded_at = self._cache[source]
            limit = self._max_age(source) if max_age is None else min(max_age, self._max_age(source))
            if refresh or not loaded_at or time.time() - loaded_at >= limit:
                fetched, fetch_error = self._fetch(source, log)
                # A failed refresh keeps the rules already loaded, rather than emptying the list.
                if fetch_error and not fetched and rules:
                    error = fetch_error
                else:
                    rules, error = fetched, fetch_error
                self._cache[source] = (rules, error, time.time())
                if source == "configured":
                    fingerprint = sorted((r["key"], r["query"], r["enabled"], r["name"]) for r in rules)
                    if fingerprint != self._fingerprint:
                        self._fingerprint = fingerprint
                        self.version += 1
            return rules, error

    def templates_loaded(self):
        return bool(self._cache["template"][2])

    def load(self, log, refresh=False, include_templates=False, max_age=None):
        """Configured rules, plus the templates if asked. Returns (rules, error message or None).

        max_age (seconds) re-reads configured rules if the stored copy is older than that.
        """
        configured, error = self._get("configured", log, refresh, max_age)
        if not include_templates:
            return list(configured), error
        templates, template_error = self._get("template", log, refresh)
        # A template that a configured rule was created from is shown once, as the configured rule.
        in_use = {r["template_id"] for r in configured if r["template_id"]}
        rules = list(configured) + [t for t in templates if t["template_id"] not in in_use]
        return rules, " ".join(e for e in (error, template_error) if e) or None

    def find(self, key):
        source = "configured" if key.startswith("configured:") else "template"
        return next((rule for rule in self._cache[source][0] if rule["key"] == key), None)


# ---------------------------------------------------------------- judging a submission

def events_of(text, mode, collector=None):
    """The events a submission would produce, as objects or plain text lines.

    XML mode yields the XML text the parser will receive: JSON objects converted, or the XML as pasted.
    With the Falcon LogScale Collector simulation on, Windows event XML yields CollectedEvents in any
    mode: the @rawstring the collector sends, carrying its @collect.* and windows.* fields.
    """
    collected = collected_events(text, collector)
    if collected:
        return collected
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        if mode == "xml":
            return [text.strip()] if is_xml(text) else []
        return [text.strip()] if mode == "raw" and (text or "").strip() else []
    if isinstance(parsed, dict):
        parsed = [parsed]
    if isinstance(parsed, list) and parsed and all(isinstance(item, dict) for item in parsed):
        return [to_xml(item) for item in parsed] if mode == "xml" else parsed
    return [text.strip()] if mode == "raw" else []


UNSUPPORTED_REASONS = {
    "correlate": "The query uses correlate(), which joins several events, possibly from other sources.",
    "join": "The query uses join(), which needs other events.",
    "selfjoinfilter": "The query uses selfJoinFilter(), which needs other events.",
    "definetable": "The query uses defineTable(), which builds a table from other events.",
    "match": "The query uses match() against a lookup file in your tenant.",
    "lookup": "The query uses a lookup file in your tenant.",
    "ioc:lookup": "The query checks CrowdStrike's threat intelligence with ioc:lookup(), which needs live intel data.",
    "test": "The query uses test() with an expression the check can't evaluate.",
    "neighbor": "The query uses neighbor(), which compares consecutive events.",
    "sequence": "The query uses sequence(), which needs events in a set order.",
    "filter after aggregation": "The query filters on a computed result after aggregating events.",
    "case after aggregation": "The query branches on a computed result after aggregating events.",
}


# Set by the connector's parser or at ingest, so no change to the log can satisfy them.
NOT_FIXABLE_IN_LOG = {"#Vendor", "Vendor", "@sourcetype", "#type", "#repo"}


def raw_of(event):
    """The @rawstring NG-SIEM would hold for one submitted event."""
    return event if isinstance(event, str) else json.dumps(event)


def view_for(event, parser, simulation=None):
    """A ParsedView from the simulated parser when possible, otherwise the approximate EventView."""
    if simulation is not None and parser:
        result = simulation.run(parser, raw_of(event))
        if result is not None and not result.error:
            return ParsedView(event, result, parser, simulation.lineage(parser))
    return EventView(event, parser)


def _evaluate_event(rule, event, parser, simulation=None):
    view = view_for(event, parser, simulation)
    computed = [name for kind, name in rule.stages if kind == "assign"]
    evaluator = Evaluator(view, computed)
    states = [evaluator.run(node) for kind, node in rule.stages if kind == "filter"]
    if FALSE in states:
        state = FALSE
    elif UNKNOWN in states:
        state = UNKNOWN
    else:
        state = TRUE
    evaluator.view = view
    return state, evaluator


def judge(rule_info, events, parser, simulation=None):
    """Whether a submission is likely to satisfy one rule, with the conditions behind it."""
    rule = rule_info["_rule"]
    base = {"key": rule_info["key"], "name": rule_info["name"], "vendor": rule_info["vendor"],
            "product": rule_info["product"], "source": rule_info["source"], "enabled": rule_info["enabled"],
            "severity": rule_info["severity"], "threshold": rule.threshold}
    if rule.endpoint_only:
        return {**base, "verdict": NOT_APPLICABLE, "summary": "Runs on Falcon sensor data, not third-party logs.",
                "conditions": [], "suggestions": [], "matching_events": 0}
    if not events:
        return {**base, "verdict": UNLIKELY, "summary": "There's no event to check.", "conditions": [],
                "suggestions": [], "matching_events": 0}
    outcomes = [_evaluate_event(rule, event, parser, simulation) for event in events]
    matching = sum(1 for state, _ in outcomes if state is TRUE)
    unknown = sum(1 for state, _ in outcomes if state is UNKNOWN)
    shown = next((ev for state, ev in outcomes if state is TRUE), None) or outcomes[0][1]
    unsupported = sorted(set(rule.unsupported) | set(shown.unsupported))
    # Tags such as #Vendor come from the parser, so a match on those alone says nothing about the log.
    content_checked = any(c.state is TRUE and not c.basis.startswith(("set by", "parser name", "assumed"))
                          for c in shown.conditions)
    if matching and matching >= rule.threshold and not content_checked:
        unsupported = unsupported or ["no condition on the log's own fields"]
    if matching and matching >= rule.threshold:
        verdict = UNCERTAIN if unsupported else LIKELY
        summary = f"{matching} of {len(events)} event(s) satisfy the rule's filter."
    elif matching:
        verdict = NEEDS_EVENTS if not unsupported else UNCERTAIN
        summary = (f"The rule needs at least {rule.threshold} matching events in its lookback window, "
                   f"and this submission has {matching}.")
    elif unknown:
        verdict = UNCERTAIN
        summary = "Some conditions depend on what the parser produces, so they can't be checked here."
    else:
        verdict = UNLIKELY
        summary = "At least one of the rule's conditions isn't met."
    if unsupported:
        summary += f" Parts of the query can't be evaluated here: {', '.join(unsupported)}."
    simulated = isinstance(getattr(shown, "view", None), ParsedView)
    reasons = []
    if verdict == UNCERTAIN or verdict == NEEDS_EVENTS:
        for part in unsupported:
            if part != "no condition on the log's own fields":
                reasons.append(UNSUPPORTED_REASONS.get(part, f"The query uses {part}, which the check can't evaluate."))
        if not parser:
            reasons.append("No parser is known for this log: select a connector so its parser can be simulated.")
        elif not simulated:
            reasons.append(f"The {parser} parser couldn't be simulated, so field names are approximate.")
        for c in shown.conditions:
            if c.state is UNKNOWN:
                reasons.append(f"{c.field}: {c.basis}.")
        if matching and not content_checked:
            reasons.append("Only fields the parser sets for every log (such as #Vendor) matched; nothing in the log itself was tested.")
        if simulated and shown.view.result.unsupported:
            reasons.append("The parser uses " + ", ".join(shown.view.result.unsupported) + ", which the simulation can't run.")
    reasons = list(dict.fromkeys(r for r in reasons if r))
    conditions = [
        {"field": c.field, "op": c.op, "expected": c.expected, "actual": c.actual,
         "met": {TRUE: "yes", FALSE: "no", UNKNOWN: "unknown"}[c.state], "basis": c.basis}
        for c in shown.conditions
    ]
    suggestions = []
    # Each suggestion the operator can accept: "condition" points at the condition it fixes, so the
    # app can make the change to the log itself. Suggestions about the connector, not the log, have none.
    fixes = []
    for index, condition in enumerate(shown.conditions if verdict != LIKELY else []):
        if condition.state is not TRUE and condition.suggestion and condition.suggestion not in suggestions:
            suggestions.append(condition.suggestion)
            applicable = condition.state is FALSE and condition.field not in NOT_FIXABLE_IN_LOG
            fixes.append({"text": condition.suggestion, "kind": "field" if applicable else None,
                          "condition": index if applicable else None})
    if rule.threshold > 1 and matching < rule.threshold:
        text = f"Send at least {rule.threshold} matching events as a JSON array."
        suggestions.append(text)
        fixes.append({"text": text, "kind": "repeat", "condition": None})
    return {**base, "verdict": verdict, "summary": summary, "conditions": conditions,
            "suggestions": suggestions, "fixes": fixes, "matching_events": matching, "reasons": reasons,
            "simulated": simulated}


def evaluate(rules, text, mode, parser, simulation=None, collector=None):
    events = events_of(text, mode, collector)
    results = []
    for rule in rules:
        parser_for_rule = parser or rule["parser"]
        try:
            results.append(judge(rule, events, parser_for_rule, simulation))
        except Exception as exc:  # One rule the reader can't handle mustn't hide the rest.
            results.append({
                "key": rule["key"], "name": rule["name"], "vendor": rule["vendor"], "product": rule["product"],
                "source": rule["source"], "enabled": rule["enabled"], "severity": rule["severity"],
                "threshold": rule["threshold"], "verdict": UNCERTAIN, "conditions": [], "suggestions": [],
                "matching_events": 0, "summary": f"This rule's query couldn't be checked ({type(exc).__name__}).",
                "reasons": [f"The check hit an error on this rule's query ({type(exc).__name__})."], "simulated": False,
            })
    firing = [r for r in results if r["verdict"] == LIKELY and r["source"] == "configured" and r["enabled"]]
    return {"events": len(events), "results": results, "will_fire": firing}


def group(results):
    """Rules grouped by vendor and product, for display."""
    groups = {}
    for result in results:
        groups.setdefault(f"{result['vendor']} / {result['product']}", []).append(result)
    return [{"group": name, "rules": items} for name, items in sorted(groups.items())]


# ---------------------------------------------------------------- building a matching log

def _set_path(event, path, value):
    parts = re.findall(r"[^.\[\]]+|\[\d+\]", path)
    node = event
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        following = parts[i + 1] if not last else None
        if part.startswith("["):
            index = int(part[1:-1])
            while len(node) <= index:
                node.append({} if following and not following.startswith("[") else [])
            if last:
                node[index] = value
            else:
                if not isinstance(node[index], (dict, list)):
                    node[index] = [] if following.startswith("[") else {}
                node = node[index]
        else:
            if last:
                node[part] = value
            else:
                if not isinstance(node.get(part), (dict, list)):
                    node[part] = [] if following.startswith("[") else {}
                node = node[part]


def _requirements(node, negate=False):
    """Conditions an event must meet for the filter to pass, taking the first branch of each or."""
    kind = node[0]
    if kind == "and":
        return [req for child in node[1] for req in _requirements(child, negate)]
    if kind == "or":
        return _requirements(node[1][0], negate) if not negate else [r for c in node[1] for r in _requirements(c, True)]
    if kind == "not":
        return _requirements(node[1], not negate)
    if kind == "cmp":
        op = node[2]
        if negate:
            op = {"=": "!=", "!=": "=", "<": ">=", ">": "<=", "<=": ">", ">=": "<"}[op]
        return [("cmp", node[1], op, node[3])]
    if kind == "call" and node[1] == "array:contains" and not negate:
        named = node[3]
        array, value = named.get("array"), named.get("value")
        if array and value:
            return [("contains", str(array[1]), str(value[1]))]
        return []
    if kind == "call" and node[1] in ("in", "cidr"):
        return [(node[1] if not negate else f"!{node[1]}", node)]
    if kind == "text" and not negate:
        return [("text", node[1])]
    return []


def _raw_path(view, name):
    if name.startswith(PREFIX):
        return name[len(PREFIX):], None
    alias = (view.profile or {}).get("aliases", {}).get(name)
    if alias:
        path, transform = alias
        return (path[0] if isinstance(path, list) else path), transform
    if name.startswith("#") or name.startswith("@") or "." in name:
        return None, None
    return name, None




def build_template(rule_info):
    """A synthetic log that should satisfy one rule, starting from its vendor's sample."""
    rule = rule_info["_rule"]
    parser = rule_info["parser"]
    if rule.endpoint_only:
        return None, "This rule runs on Falcon sensor data, so no third-party log can trigger it."
    base_id = PROFILES.get(parser, {}).get("sample")
    base = None
    if base_id:
        rendered = render_sample(base_id)
        try:
            base = json.loads(rendered)
        except ValueError:
            if PROFILES.get(parser, {}).get("reader"):
                # XML, CSV and similar text can't be safely rewritten, so say what to change instead.
                check = judge(rule_info, [rendered], parser)
                note = ""
                if check["verdict"] != LIKELY and check["suggestions"]:
                    note = ("This source sends text, so the sample wasn't changed to fit the rule. To match it: "
                            + " ".join(check["suggestions"]))
                return rendered, note
            base = rendered  # key=value text, which can be edited field by field
    kv_text = base if isinstance(base, str) else None
    if kv_text is not None:
        base = dict(text_fields(kv_text))
    event = base if isinstance(base, dict) else {"message": f"{MARKER} correlation rule test"}
    view = EventView(event, parser)
    unmet = []
    for kind, node in rule.stages:
        if kind != "filter":
            continue
        for requirement in _requirements(node):
            if requirement[0] == "text":
                event["message"] = f"{event.get('message', '')} {requirement[1]}".strip()
                continue
            if requirement[0] in ("in", "!in", "cidr", "!cidr"):
                call = requirement[1]
                target = call[3].get("field") or (call[2][0] if call[2] else None)
                values = call[3].get("values") or call[3].get("subnet")
                path, transform = _raw_path(view, str(target[1])) if target else (None, None)
                if not path or not values:
                    continue
                options = [str(v) for v in values[1]] if values[0] == "list" else [str(values[1])]
                if requirement[0] == "in":
                    _set_path(event, path, raw_value_for(transform, options[0].replace("*", "test")))
                elif requirement[0] == "cidr":
                    network = ipaddress.ip_network(options[0], strict=False)
                    _set_path(event, path, str(network.network_address + 1))
                elif requirement[0] == "!in":
                    _set_path(event, path, f"{MARKER}-value")
                continue
            if requirement[0] == "contains":
                continue  # Array membership is decided by the parser; only the simulation can place it.
            _, name, op, value = requirement
            if len(value) != 2 or value[0] not in ("string", "word", "regex"):
                unmet.append(f"{name} must equal a computed value")
                continue
            value_kind, expected = value
            path, transform = _raw_path(view, name)
            if not path:
                continue
            if op == "!=":
                current = EventView(event, parser).lookup(name, "=", None).value
                if current is not None and current == str(expected):
                    _set_path(event, path, f"{MARKER}-value")
                continue
            if op in ("<", ">", "<=", ">="):
                number = float(expected)
                wanted = number + 1 if op == ">" else number - 1 if op == "<" else number
                _set_path(event, path, int(wanted) if wanted.is_integer() else wanted)
                continue
            example = example_value(value_kind, expected)
            if example is None:
                unmet.append(f"{name} must match /{expected[0]}/")
                continue
            _set_path(event, path, raw_value_for(transform, example))
    events = [event]
    if rule.threshold > 1:
        events = []
        for index in range(rule.threshold):
            copy_event = copy.deepcopy(event)
            if rule.distinct_field:
                path, _ = _raw_path(view, rule.distinct_field)
                if path:
                    current = EventView(copy_event, parser).lookup(rule.distinct_field, "=", None).value or "value"
                    _set_path(copy_event, path, f"{current}-{index + 1}")
            events.append(copy_event)
    note = ""
    if unmet:
        note = "Edit before sending: " + "; ".join(unmet) + "."
    if kv_text is not None:
        if rule.threshold > 1:
            note = f"{note} The rule needs {rule.threshold} matching events, so send this line {rule.threshold} times.".strip()
        return _apply_kv(kv_text, event), note
    return (events[0] if len(events) == 1 else events), note


def _apply_kv(text, fields):
    """Write changed key=value pairs back into a syslog line, keeping everything else as it was."""
    original = text_fields(text)
    for key, value in fields.items():
        if original.get(key) == str(value):
            continue
        value = str(value)
        rendered = f'"{value}"' if re.search(r'[\s"]', value) or not value else value
        pattern = re.compile(rf'(?<![\w.]){re.escape(key)}=("(?:[^"\\]|\\.)*"|\S+)')
        if pattern.search(text):
            text = pattern.sub(lambda match: f"{key}={rendered}", text, count=1)
        else:
            text = f"{text} {key}={rendered}"
    return text


def template_entry(rule, simulation=None):
    """One dropdown entry: a generated log for a rule, or None if no third-party log fits it.

    With a parser simulation, the log is built against the real parser and confirmed by simulating
    it. Without one, it falls back to the approximate field mappings.
    """
    if rule["endpoint_only"]:
        return None
    parser = rule["parser"]
    simulated = False
    try:
        from generator import generate
        generated = generate(rule, simulation) if simulation is not None and simulation.active else None
        correlated = _correlate_sample(rule, simulation)
        if correlated:
            generated = correlated
        if generated:
            log, note, parser, simulated = generated["log"], generated["note"], generated["parser"], True
            check = generated["check"]
            is_text = isinstance(log, str)
            text = generated["text"]
        else:
            log, note = build_template(rule)
            if log is None:
                return None
            is_text = isinstance(log, str)
            text = log if is_text else json.dumps(log, indent=2)
            check = judge(rule, events_of(text, "raw" if is_text else "event"), parser, simulation)
    except Exception:  # Leave out a rule whose query can't be turned into a log.
        return None
    if check["verdict"] != LIKELY and not note:
        # Never silently incomplete: say why the sample may not trigger the rule.
        reasons = check.get("reasons") or []
        note = ("Why it may not fire: " + " ".join(reasons[:4])) if reasons else "The check doesn't expect this sample to trigger the rule."
    return {
        "parser": parser,
        "simulated": simulated,
        "reasons": check.get("reasons") or [],
        "incomplete": check["verdict"] != LIKELY,
        "id": f"rule:{rule['key']}",
        "label": rule["name"],
        "group": f"{rule['vendor']} / {rule['product']}",
        "rule_key": rule["key"],
        "rule_source": rule["source"],
        "enabled": rule["enabled"],
        "verdict": check["verdict"],
        "note": note,
        "format": "text" if is_text else "json",
        "log": text,
    }


def _correlate_sample(rule, simulation):
    """For a correlate() rule: this source's event, built from its own sub-search.

    The rule can only fire with the other sources' events too, so the verdict is at best "needs more
    events" and the note points to the Missing data panel, which builds the companion events.
    """
    if simulation is None or not simulation.active or "correlate" not in (rule.get("query") or ""):
        return None
    from generator import generate
    from missing import pseudo_rules
    parsed, pseudos = pseudo_rules(rule)
    if not parsed:
        return None
    for sub in parsed["subs"]:
        generated = generate(pseudos[sub["name"]], simulation)
        if not generated:
            continue
        others = [s["name"] for s in parsed["subs"] if s["name"] != sub["name"]]
        check = dict(generated["check"])
        if check["verdict"] == LIKELY:
            check["verdict"] = NEEDS_EVENTS
        check["reasons"] = [f"This rule joins events from {len(parsed['subs'])} sources ({', '.join(s['name'] for s in parsed['subs'])}). "
                            f"This log is the {sub['name']} event; also send the {', '.join(others)} event(s), built in "
                            "Missing data below, with the same shared value."] + list(check.get("reasons") or [])
        note = (f"This is the {sub['name']} event. The rule also needs the {', '.join(others)} event(s), from other sources, "
                f"{'in that order ' if parsed['sequence'] else ''}{'within ' + parsed['within'] if parsed['within'] else ''}: "
                "use Missing data below to choose the shared value and build them. " + (generated.get("note") or ""))
        return {**generated, "check": check, "verdict": check["verdict"], "note": note.strip()}
    return None


def rule_templates(rules, simulation=None, cache=None):
    """Dropdown entries: one generated log per rule that a third-party log could trigger.

    cache maps (rule key, query) to an entry, so each rule's sample is only built once.
    """
    entries = []
    for rule in rules:
        key = (rule["key"], rule["query"], rule["enabled"])
        if cache is not None and key in cache:
            entry = cache[key]
        else:
            entry = template_entry(rule, simulation)
            if cache is not None:
                cache[key] = entry
        if entry:
            entries.append(entry)
    return sorted(entries, key=lambda e: (e["group"], e["label"].lower()))
