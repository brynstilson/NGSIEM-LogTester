"""XML send mode: convert JSON events to XML, and check that XML the operator pasted is well formed."""
import re
import xml.etree.ElementTree as ET

ROOT_TAG = "event"
# Element names: a letter or underscore first, then letters, digits, hyphens, underscores or dots.
# Colons are left out, since a prefix would need a namespace declaration.
_INVALID_NAME_CHARS = re.compile(r"[^A-Za-z0-9_.\-]")
# Characters XML 1.0 can't hold at all, even escaped.
_INVALID_XML_CHARS = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")
# Entity declarations are refused outright, so no document can expand entities (billion laughs).
_DOCTYPE = re.compile(r"<!DOCTYPE|<!ENTITY", re.IGNORECASE)


def element_name(key):
    """A valid XML element name for a JSON key."""
    name = _INVALID_NAME_CHARS.sub("_", str(key)) or "_"
    if not (name[0].isalpha() or name[0] == "_") or name.lower().startswith("xml"):
        name = f"_{name}"
    return name


def _text(value):
    if isinstance(value, bool):
        value = "true" if value else "false"
    return _INVALID_XML_CHARS.sub("", str(value))


def _fill(element, value):
    if isinstance(value, dict):
        for key, child in value.items():
            _append(element, key, child)
    elif value is not None:
        element.text = _text(value)


def _append(parent, key, value):
    name = element_name(key)
    # A list becomes one element per item, all with the field's name.
    for item in value if isinstance(value, list) else [value]:
        if isinstance(item, list):
            child = ET.SubElement(parent, name)
            for nested in item:
                _append(child, "item", nested)
        else:
            _fill(ET.SubElement(parent, name), item)


def to_xml(event):
    """One JSON object as a single-line XML document: <event><field>value</field>...</event>."""
    root = ET.Element(ROOT_TAG)
    _fill(root, event)
    return ET.tostring(root, encoding="unicode", short_empty_elements=True)


def xml_problem(text):
    """None when text is one well-formed XML document, otherwise why not."""
    stripped = (text or "").strip()
    if not stripped.startswith("<"):
        return "it doesn't start with an XML element"
    if _DOCTYPE.search(stripped):
        return "DOCTYPE and ENTITY declarations aren't allowed"
    try:
        ET.fromstring(stripped)
    except ET.ParseError as exc:
        return str(exc)
    return None


def is_xml(text):
    return xml_problem(text) is None
