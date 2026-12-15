"""Client reports in plain language, written by a model or by a template.

The model only rewords. It gets the findings ronda proved, and its answer is
rejected unless every item points at real finding ids, every finding of low
severity or worse is covered, and every number, link and domain in the text
already appears in the findings. A rejected answer is retried once with the
reasons; if it still fails, the report falls back to the template, which
needs no model at all.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from ronda.grade import grade, score
from ronda.models import Finding, Severity, SiteResult
from ronda.plain import wording

WHO = {"you", "developer", "hosting"}
NUMBER = re.compile(r"(?<![\w.])\d+(?:[.,]\d+)*(?![\w])")
URL = re.compile(r"https?://[^\s)\]>`\"']+", re.I)
DOMAIN = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|cl|net|org|io|dev|app|co|ai|es|ar|mx|pe|info|biz|xyz)\b", re.I
)

LABELS = {
    "en": {
        "title": "Security check",
        "checked": "checked",
        "grade": "grade",
        "attention": "What needs attention",
        "nice": "Nice to have",
        "good": "What already looks good",
        "todo": "What to do",
        "who": "Who",
        "who_you": "you",
        "who_developer": "your web developer",
        "who_hosting": "your hosting provider",
        "urgent": "urgent",
        "important": "important",
        "worth": "worth doing",
        "none": "ronda found nothing that needs attention.",
        "footer": "Every point above comes from an automated check that ronda ran on {date}. {source} "
        "ronda checked that the text only uses these {n} findings.",
        "by_model": "Written by the model {model}.",
        "by_template": "Written from ronda's built-in wording.",
        "categories": {
            "https": "HTTPS",
            "tls": "Security certificate",
            "headers": "Browser protections",
            "cookies": "Cookies",
            "exposure": "No private files exposed",
            "email": "Protection against fake emails",
        },
    },
    "es": {
        "title": "Revisión de seguridad",
        "checked": "revisado el",
        "grade": "nota",
        "attention": "Lo que necesita atención",
        "nice": "Recomendable",
        "good": "Lo que ya está bien",
        "todo": "Qué hacer",
        "who": "Quién",
        "who_you": "usted",
        "who_developer": "su desarrollador web",
        "who_hosting": "su proveedor de hosting",
        "urgent": "urgente",
        "important": "importante",
        "worth": "conviene hacerlo",
        "none": "ronda no encontró nada que necesite atención.",
        "footer": "Cada punto de este informe viene de un chequeo automático que ronda hizo el {date}. "
        "{source} ronda verificó que el texto solo usa estos {n} hallazgos.",
        "by_model": "Redactado por el modelo {model}.",
        "by_template": "Redactado con los textos incluidos en ronda.",
        "categories": {
            "https": "HTTPS",
            "tls": "Certificado de seguridad",
            "headers": "Protecciones del navegador",
            "cookies": "Cookies",
            "exposure": "Sin archivos privados expuestos",
            "email": "Protección contra correos falsos",
        },
    },
}


@dataclass
class Report:
    site: str
    markdown: str
    source: str  # "template" or "model:<name>"
    data: dict[str, Any]
    rejected: list[list[str]] = field(default_factory=list)


class LLMError(Exception):
    pass


class OpenAICompatible:
    """Any server with an OpenAI-style /chat/completions endpoint: Ollama, OpenAI, OpenRouter, vLLM..."""

    def __init__(self, base_url: str, model: str, api_key: str | None = None, timeout: float = 120.0):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout = timeout

    def chat(self, messages: list[dict[str, str]]) -> str:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": 0.2,
            "response_format": {"type": "json_object"},
        }
        try:
            return self._post(body)
        except LLMError as exc:
            if "HTTP 400" not in str(exc):
                raise
            body.pop("response_format")  # some servers don't support JSON mode
            return self._post(body)

    def _post(self, body: dict[str, Any]) -> str:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(
            self.base_url + "/chat/completions", data=json.dumps(body).encode(), headers=headers
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise LLMError(f"HTTP {exc.code} from {self.base_url}") from exc
        except (OSError, ValueError) as exc:
            raise LLMError(f"could not reach {self.base_url}: {exc}") from exc
        try:
            return data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError("the answer has no choices[0].message.content") from exc


def client_from_settings(llm) -> OpenAICompatible | None:
    if not llm.enabled:
        return None
    return OpenAICompatible(llm.base_url, llm.model, os.environ.get(llm.api_key_env), llm.timeout)


def _reportable(site: SiteResult) -> list[Finding]:
    return [f for f in site.sorted_findings() if f.severity >= Severity.LOW]


def summary_line(site: str, n: int, urgent: int, lang: str = "en") -> str:
    """One opening sentence with the right singular and plural forms."""
    rest = n - urgent
    if lang == "es":
        if n == 0:
            return f"{site} pasó todos los chequeos de esta ronda."
        head = (
            f"{site} tiene 1 punto que necesita atención"
            if n == 1
            else (f"{site} tiene {n} puntos que necesitan atención")
        )
        if n == 1:
            return head + (" y es urgente." if urgent else ".")
        if urgent == 0:
            return head + ", ninguno urgente."
        if rest == 0:
            return head + " y todos son urgentes."
        return head + f": {urgent} {'urgente' if urgent == 1 else 'urgentes'} y {rest} más."
    if n == 0:
        return f"{site} passed every check in this round."
    head = f"1 thing needs attention on {site}" if n == 1 else f"{n} things need attention on {site}"
    if n == 1:
        return head + (" and it is urgent." if urgent else ".")
    if urgent == 0:
        return head + ", none of them urgent."
    if rest == 0:
        return head + ", all of them urgent."
    return head + f": {urgent} urgent and {rest} more."


def template_data(site: SiteResult, lang: str = "en") -> dict[str, Any]:
    items = []
    for f in site.sorted_findings():
        title, why, what, who = wording(f, lang)
        items.append(
            {"finding_ids": [f.id], "title": title, "why_it_matters": why, "what_to_do": what, "who": who}
        )
    findings = _reportable(site)
    urgent = sum(1 for f in findings if f.severity >= Severity.HIGH)
    summary = summary_line(site.name, len(findings), urgent, lang)
    return {"summary": summary, "items": items}


def messages(site: SiteResult, lang: str = "en") -> list[dict[str, str]]:
    language = {"es": "Spanish (neutral Latin American)", "en": "English"}.get(lang, lang)
    system = (
        "You turn website security findings into a short report for a small-business owner who is not "
        "technical. Rules: use ONLY the findings provided; never add problems, numbers, names, links, "
        "products or advice that are not in them; every item must list the ids of the findings it "
        "explains; cover every finding with severity low or worse; you may group related findings "
        "in one item; keep each field to one or two short sentences; no jargon without a plain "
        f"explanation. Write in {language}. Reply with JSON only, in this shape: "
        '{"summary": "...", "items": [{"finding_ids": ["..."], "title": "...", '
        '"why_it_matters": "...", "what_to_do": "...", "who": "you|developer|hosting"}]}'
    )
    payload = {
        "site": site.name,
        "url": site.url,
        "grade": grade(site.findings),
        "findings": [
            {k: v for k, v in f.to_dict().items() if k in ("id", "severity", "title", "evidence", "fix")}
            for f in site.sorted_findings()
        ],
    }
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": json.dumps(payload, ensure_ascii=False, indent=1)},
    ]


def parse(text: str) -> dict[str, Any]:
    text = text.strip()
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        raise ValueError("no JSON object in the answer")
    return json.loads(text[start : end + 1])


def _allowed(site: SiteResult) -> tuple[set[str], set[str]]:
    corpus = [site.name, site.url, site.client or ""]
    for f in site.findings:
        corpus += [f.title, f.evidence, f.fix, json.dumps(f.details)]
    text = "\n".join(corpus)
    numbers = {_norm(n) for n in NUMBER.findall(text)}
    counts = Counter(f.severity for f in site.findings)
    numbers |= {str(len(site.findings)), str(len(_reportable(site))), str(score(site.findings))}
    numbers |= {str(c) for c in counts.values()}
    at_least = {sev: sum(1 for f in site.findings if f.severity >= sev) for sev in Severity}
    numbers |= {str(c) for c in at_least.values()}
    numbers.add(str(at_least[Severity.LOW] - at_least[Severity.HIGH]))
    hosts = {d.lower() for d in DOMAIN.findall(text)}
    hosts |= {u.split("/")[2].lower() for u in URL.findall(text)}
    return numbers, hosts


def _norm(number: str) -> str:
    return number.replace(",", "").replace(".", "")


def validate(data: Any, site: SiteResult) -> list[str]:
    """Reasons to reject a model's report. An empty list means it is grounded."""
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        return ["the answer must be a JSON object with an items list"]
    problems: list[str] = []
    known = {f.id for f in site.findings}
    covered: set[str] = set()
    texts = [str(data.get("summary", ""))]
    if not texts[0].strip():
        problems.append("summary is empty")
    for i, item in enumerate(data["items"], 1):
        if not isinstance(item, dict):
            problems.append(f"item {i} is not an object")
            continue
        ids = item.get("finding_ids")
        if not isinstance(ids, list) or not ids:
            problems.append(f"item {i} lists no finding_ids")
            ids = []
        for fid in ids:
            if fid not in known:
                problems.append(f"item {i} cites {fid!r}, which is not one of the findings")
            covered.add(str(fid))
        for key in ("title", "why_it_matters", "what_to_do"):
            value = item.get(key)
            if not isinstance(value, str) or not value.strip():
                problems.append(f"item {i} has no {key}")
            else:
                texts.append(value)
        if item.get("who") not in WHO:
            problems.append(f"item {i}: who must be one of {sorted(WHO)}")
    missing = [f.id for f in _reportable(site) if f.id not in covered]
    if missing:
        problems.append("these findings are not covered: " + ", ".join(missing))

    numbers, hosts = _allowed(site)
    joined = "\n".join(texts)
    invented = sorted({n for n in NUMBER.findall(joined) if _norm(n) not in numbers})
    if invented:
        problems.append("numbers that are not in the findings: " + ", ".join(invented))
    foreign = sorted(
        {u for u in URL.findall(joined) if u.split("/")[2].lower() not in hosts}
        | {d for d in DOMAIN.findall(joined) if d.lower() not in hosts}
    )
    if foreign:
        problems.append("links or domains that are not in the findings: " + ", ".join(foreign))
    return problems


def explain(
    site: SiteResult, client: OpenAICompatible | None = None, lang: str = "en", attempts: int = 2
) -> Report:
    rejected: list[list[str]] = []
    if client is not None:
        convo = messages(site, lang)
        for _ in range(max(1, attempts)):
            try:
                answer = client.chat(convo)
            except LLMError as exc:
                rejected.append([str(exc)])
                break
            try:
                data = parse(answer)
                problems = validate(data, site)
            except ValueError as exc:
                data, problems = None, [f"not valid JSON: {exc}"]
            if not problems:
                source = f"model:{client.model}"
                return Report(site.name, render(site, data, source, lang), source, data, rejected)
            rejected.append(problems)
            convo = convo + [
                {"role": "assistant", "content": answer},
                {
                    "role": "user",
                    "content": "Your report was rejected:\n- " + "\n- ".join(problems) + "\nFix it and reply "
                    "with the full JSON again, using only the findings.",
                },
            ]
    data = template_data(site, lang)
    return Report(site.name, render(site, data, "template", lang), "template", data, rejected)


def render(site: SiteResult, data: dict[str, Any], source: str, lang: str = "en") -> str:
    labels = LABELS.get(lang, LABELS["en"])
    by_id = {f.id: f for f in site.findings}
    date = site.scanned_at[:10]
    out = [
        f"# {labels['title']}: {site.name}",
        "",
        f"{site.url} · {labels['checked']} {date} · {labels['grade']} **{grade(site.findings)}** "
        f"({score(site.findings)}/100)",
        "",
        data["summary"].strip(),
        "",
    ]
    attention, nice = [], []
    for item in data["items"]:
        worst = max((by_id[i].severity for i in item["finding_ids"] if i in by_id), default=Severity.INFO)
        (attention if worst >= Severity.LOW else nice).append((worst, item))
    attention.sort(key=lambda p: -p[0])
    if attention:
        out += [f"## {labels['attention']}", ""]
        for n, (worst, item) in enumerate(attention, 1):
            level = (
                labels["urgent"]
                if worst >= Severity.HIGH
                else labels["important"]
                if worst >= Severity.MEDIUM
                else labels["worth"]
            )
            who = labels.get(f"who_{item['who']}", item["who"])
            out += [
                f"### {n}. {item['title'].strip()} ({level})",
                "",
                item["why_it_matters"].strip(),
                "",
                f"**{labels['todo']}:** {item['what_to_do'].strip()} **{labels['who']}:** {who}.",
                "",
            ]
    else:
        out += [labels["none"], ""]
    if nice:
        out += [f"## {labels['nice']}", ""]
        out += [f"- {item['title'].strip()}: {item['what_to_do'].strip()}" for _, item in nice]
        out.append("")
    flagged = {by_id[i].category for _, item in attention for i in item["finding_ids"] if i in by_id}
    checked = site.facts.get("checked", list(labels["categories"]))
    good = [name for cat, name in labels["categories"].items() if cat in checked and cat not in flagged]
    if good:
        out += [f"## {labels['good']}", ""] + [f"- {name}" for name in good] + [""]
    if source == "template":
        by = labels["by_template"]
    else:
        by = labels["by_model"].format(model=source.split(":", 1)[1])
    out += ["---", "", "_" + labels["footer"].format(date=date, source=by, n=len(site.findings)) + "_", ""]
    return "\n".join(out)
