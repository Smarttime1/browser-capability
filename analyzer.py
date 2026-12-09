"""محرّك مراجعة دفاعي محلي من SMART TIME."""

from __future__ import annotations

import ipaddress

import json

import re

from urllib.parse import urlsplit

_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+\Z", re.ASCII)

_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

def _json(text):
    def distinct(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("JSON فيه مفاتيح مكررة.")
            result[key] = value
        return result
    try:
        result = json.loads(text, object_pairs_hook=distinct)
    except (json.JSONDecodeError, RecursionError):
        raise ValueError("JSON غير صالح.") from None
    if not isinstance(result, dict):
        raise ValueError("المطلوب كائن JSON.")
    return result

def _parse(text):
    """Read a single response as saved text, or headers in a JSON envelope."""
    headers = {}
    context = {}

    def add(name, value):
        if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
            raise ValueError("اسم ترويسة HTTP غير صالح.")
        if not isinstance(value, str) or _CTRL.search(value):
            raise ValueError("قيمة ترويسة HTTP غير صالحة.")
        headers.setdefault(name.lower(), []).append(value.strip(" \t"))

    if text.lstrip().startswith(("{", "[")):
        obj = _json(text)
        raw = obj.get("headers", obj)
        if "headers" in obj:
            context = {key: val for key, val in obj.items() if key != "headers"}
        if not isinstance(raw, dict):
            raise ValueError("الحقل headers لازم يكون كائن JSON.")
        for name, values in raw.items():
            if not isinstance(values, list):
                values = [values]
            for value in values:
                add(name, value)
        return headers, context

    lines = text.lstrip("\r\n").split("\n")
    if lines and re.fullmatch(r"HTTP/\d+(?:\.\d+)?[ \t]+[1-5]\d\d(?:[ \t]+[^\r\n]*)?\r?", lines[0]):
        lines = lines[1:]
    for line in lines:
        if line.endswith("\r"):
            line = line[:-1]
        if not line:
            break
        name, sep, value = line.partition(":")
        if not sep:
            raise ValueError("كل سطر لازم يكون ترويسة بصيغة Name: value.")
        add(name, value)
    if not headers and not text.strip():
        raise ValueError("المدخل فارغ؛ استخدم {} لعينة بلا ترويسات.")
    return headers, context

def _add(out, severity, message, fix=None):
    finding = {"severity": severity, "message": message}
    if fix:
        finding["fix"] = fix
    out.append(finding)

def _result(title, out, **details):
    return {"summary": f"{title}: {len(out)} ملاحظة في العينة.", "findings": out, "details": details}

def _comma_fields(value):
    """Split HTTP list members without breaking quoted strings."""
    quoted = escaped = False
    start = 0
    for i, char in enumerate(value):
        if escaped:
            escaped = False
        elif quoted and char == chr(92):
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted and char == ",":
            yield value[start:i]
            start = i + 1
    yield value[start:]

_FEATURES = ("camera", "microphone", "geolocation", "payment", "usb", "serial", "hid", "display-capture")

_PP_TOKEN = re.compile(r'(?:[a-z][a-z0-9-]*)[ \t]*=[ \t]*(\*|\((?:[^"()]|"[^"]*")*\))[ \t]*(?:;[ \t]*[a-z*][a-z0-9_.\-*]*(?:[ \t]*=[ \t]*(?:[a-z0-9_.\-*]+|"[^"]*"))?)*\Z', re.ASCII)

def _permissions(headers, _):
    out = []
    configured = {}
    modern = headers.get("permissions-policy", [])
    if not modern:
        _add(out, "info", "Permissions-Policy غير موجودة؛ بعض الميزات تملك قيوداً افتراضية.")
    for header in modern:
        for part in _comma_fields(header):
            part = part.strip()
            hit = _PP_TOKEN.fullmatch(part)
            if not hit:
                _add(out, "low", "وجد تصريح Permissions-Policy لا يطابق الصيغة المدعومة.")
                continue
            feature = part.partition("=")[0].strip()
            value = hit.group(1)
            if feature in configured:
                _add(out, "low", "إحدى ميزات Permissions-Policy مضبوطة أكثر من مرة.")
            configured[feature] = value
    for feature in _FEATURES:
        val = configured.get(feature)
        if val == "*" or val == "(*)":
            _add(out, "medium", f"الميزة {feature} متاحة عبر جميع المصادر وفق التصريح.",
                 "اقصر الميزة على التطبيق أو عطّلها إذا كانت غير لازمة.")
    return _result("صلاحيات المتصفح", out, configured_sensitive_features=sum(x in configured for x in _FEATURES))

def audit(text: str) -> dict:
    if not isinstance(text, str) or len(text) > 1_000_000:
        raise ValueError("أدخل عينة نصية لا تتجاوز مليون محرف.")
    return _permissions(*_parse(text))
