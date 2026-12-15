import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from ronda.models import Finding, Severity, SiteResult
from ronda.plain import EN, ES, wording
from ronda.report import OpenAICompatible, explain, messages, parse, render, template_data, validate

FINDINGS = [
    Finding(
        "tls.expiring",
        "tls",
        Severity.HIGH,
        "The certificate expires in 6 days",
        "The certificate for bakery.example is valid until 2026-12-21 (6 days left), issued by R11.",
        "Renew the certificate now.",
        {"days_left": 6, "expires": "2026-12-21"},
    ),
    Finding(
        "exposure.env",
        "exposure",
        Severity.CRITICAL,
        "The .env file is public",
        "GET /.env answered 200.",
        "Hide it.",
    ),
    Finding(
        "email.dmarc.missing",
        "email",
        Severity.MEDIUM,
        "No DMARC",
        "_dmarc.bakery.example has none.",
        "Add it.",
    ),
    Finding(
        "exposure.no_security_txt", "exposure", Severity.INFO, "No security.txt", "Missing.", "Publish it."
    ),
]
SITE = SiteResult(
    name="Bakery",
    url="https://bakery.example",
    scanned_at="2026-12-15T10:00:00Z",
    findings=FINDINGS,
    facts={"checked": ["https", "tls", "headers", "cookies", "exposure", "email"]},
)


def good_answer(**override):
    data = {
        "summary": "Two urgent problems on Bakery and one more to plan.",
        "items": [
            {
                "finding_ids": ["exposure.env"],
                "title": "Your passwords file is public",
                "why_it_matters": "Anyone can read the keys to your database and payments.",
                "what_to_do": "Hide the file and change every key in it.",
                "who": "developer",
            },
            {
                "finding_ids": ["tls.expiring"],
                "title": "The padlock certificate ends in 6 days",
                "why_it_matters": "After 2026-12-21 browsers will warn visitors away.",
                "what_to_do": "Renew it and turn on automatic renewal.",
                "who": "hosting",
            },
            {
                "finding_ids": ["email.dmarc.missing"],
                "title": "Fake emails can use your name",
                "why_it_matters": "Customers could get false invoices from bakery.example.",
                "what_to_do": "Add a DMARC record.",
                "who": "you",
            },
        ],
    }
    data.update(override)
    return data


def test_every_finding_id_has_wording_in_both_languages():
    assert EN.keys() == ES.keys()
    ids = [
        "headers.version_leak.server",
        "cookies.httponly.PHPSESSID",
        "ronda.check_failed.tls",
        "exposure.git",
    ]
    for fid in ids:
        f = Finding(fid, "x", Severity.LOW, "fallback", "e", "f")
        assert wording(f, "es")[0] != "fallback"
    assert wording(FINDINGS[0], "es")[0] == "El certificado de seguridad vence en 6 días"
    unknown = Finding("new.check", "x", Severity.LOW, "Own title", "e", "own fix")
    assert wording(unknown, "es") == ("Own title", "e", "own fix", "developer")


def test_a_grounded_answer_passes():
    assert validate(good_answer(), SITE) == []


@pytest.mark.parametrize(
    "change, reason",
    [
        ({"items": []}, "not covered: exposure.env, tls.expiring, email.dmarc.missing"),
        ({"summary": "  "}, "summary is empty"),
        ({"summary": "We found 14 open ports."}, "numbers that are not in the findings: 14"),
        ({"summary": "Read https://evil.example/fix now."}, "links or domains"),
        ({"summary": "Buy protection at cheapssl.com today."}, "cheapssl.com"),
    ],
)
def test_ungrounded_answers_are_rejected(change, reason):
    assert any(reason in p for p in validate(good_answer(**change), SITE))


def test_invented_ids_and_bad_fields_are_rejected():
    data = good_answer()
    data["items"][0]["finding_ids"] = ["exposure.env", "ports.open"]
    data["items"][1]["who"] = "the government"
    data["items"][2]["what_to_do"] = ""
    problems = validate(data, SITE)
    assert any("'ports.open'" in p for p in problems)
    assert any("who must be one of" in p for p in problems)
    assert any("item 3 has no what_to_do" in p for p in problems)
    assert validate([], SITE) == ["the answer must be a JSON object with an items list"]


def test_parse_takes_json_out_of_fences():
    assert parse('```json\n{"a": 1}\n```') == {"a": 1}
    with pytest.raises(ValueError):
        parse("no json here")


def test_template_report_in_spanish():
    report = explain(SITE, lang="es")
    md = report.markdown
    assert report.source == "template"
    assert "# Revisión de seguridad: Bakery" in md and "nota **F**" in md
    assert "### 1. El archivo con las claves del sitio es público (urgente)" in md
    assert "### 3. Cualquiera puede enviar correos" in md and "(importante)" in md
    assert "## Recomendable" in md and "security.txt" in md
    assert "- Protecciones del navegador" in md and "- Cookies" in md
    assert "Certificado de seguridad\n" not in md  # flagged, so not listed as good
    assert "Redactado con los textos incluidos en ronda" in md
    assert validate(template_data(SITE, "es"), SITE) == []


def test_clean_site_report():
    clean = SiteResult(name="Clinic", url="https://clinic.example", scanned_at="2026-12-15T10:00:00Z")
    md = explain(clean).markdown
    assert "Clinic passed every check" in md and "ronda found nothing" in md


def test_prompt_contains_only_the_findings():
    system, user = messages(SITE, "es")
    assert "Spanish" in system["content"] and "ONLY the findings" in system["content"]
    payload = json.loads(user["content"])
    assert [f["id"] for f in payload["findings"]][0] == "exposure.env"
    assert "details" not in payload["findings"][0]


class FakeModel:
    """A local /chat/completions server that replays answers and records requests."""

    def __init__(self, answers, status=200):
        self.answers = list(answers)
        self.requests = []
        self.status = status
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.requests.append((self.headers.get("Authorization"), body))
                if fake.status != 200:
                    self.send_response(fake.status)
                    self.end_headers()
                    return
                content = fake.answers.pop(0)
                out = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def fake_model():
    made = []

    def make(answers, status=200):
        made.append(FakeModel(answers, status))
        return made[-1]

    yield make
    for m in made:
        m.close()


def test_model_report_is_used_when_grounded(fake_model):
    model = fake_model([json.dumps(good_answer())])
    report = explain(SITE, OpenAICompatible(model.url, "llama3.1:8b", api_key="k"))
    assert report.source == "model:llama3.1:8b" and report.rejected == []
    assert "### 1. Your passwords file is public (urgent)" in report.markdown
    assert "Written by the model llama3.1:8b" in report.markdown
    auth, body = model.requests[0]
    assert auth == "Bearer k" and body["model"] == "llama3.1:8b"
    assert body["response_format"] == {"type": "json_object"}


def test_rejected_answer_is_retried_with_the_reasons(fake_model):
    bad = good_answer(summary="We also found 14 open ports.")
    model = fake_model([json.dumps(bad), "```json\n" + json.dumps(good_answer()) + "\n```"])
    report = explain(SITE, OpenAICompatible(model.url, "m"))
    assert report.source == "model:m"
    assert report.rejected == [["numbers that are not in the findings: 14"]]
    retry = model.requests[1][1]["messages"]
    assert "numbers that are not in the findings: 14" in retry[-1]["content"]


def test_falls_back_to_the_template(fake_model):
    model = fake_model(["not json", json.dumps({"items": []})])
    report = explain(SITE, OpenAICompatible(model.url, "m"), lang="es")
    assert report.source == "template" and len(report.rejected) == 2
    down = fake_model([], status=500)
    report = explain(SITE, OpenAICompatible(down.url, "m"))
    assert report.source == "template" and "HTTP 500" in report.rejected[0][0]


def test_servers_without_json_mode(fake_model):
    model = fake_model([], status=400)
    with pytest.raises(Exception, match="HTTP 400"):
        OpenAICompatible(model.url, "m").chat([{"role": "user", "content": "hi"}])
    assert "response_format" not in model.requests[1][1]


def test_render_groups_and_orders_items():
    data = good_answer()
    data["items"].reverse()
    md = render(SITE, data, "model:m")
    assert md.index("Your passwords file") < md.index("The padlock") < md.index("Fake emails")


def test_summary_line_singular_and_plural():
    from ronda.report import summary_line

    assert summary_line("Shop", 0, 0) == "Shop passed every check in this round."
    assert summary_line("Shop", 1, 1) == "1 thing needs attention on Shop and it is urgent."
    assert summary_line("Shop", 3, 0) == "3 things need attention on Shop, none of them urgent."
    assert summary_line("Shop", 4, 1) == "4 things need attention on Shop: 1 urgent and 3 more."
    assert summary_line("Tienda", 1, 0, "es") == "Tienda tiene 1 punto que necesita atención."
    assert (
        summary_line("Tienda", 5, 1, "es")
        == "Tienda tiene 5 puntos que necesitan atención: 1 urgente y 4 más."
    )
    assert (
        summary_line("Tienda", 2, 2, "es")
        == "Tienda tiene 2 puntos que necesitan atención y todos son urgentes."
    )
