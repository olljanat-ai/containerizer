"""SQL Server results store and the read-only web UI.

The integration tests need a SQL Server: set CONTAINERIZER_TEST_SQL to an admin connection string
(and CONTAINERIZER_SQL_PASSWORD), e.g. the container from results/compose.yaml or the CI service.
"""
import json
import os
import re
import threading
import urllib.error
import urllib.request
import uuid
from collections import Counter
from datetime import datetime
from http.server import ThreadingHTTPServer

import pytest

from containerizer import sqlstore, webui
from containerizer.assess import Finding, assess
from containerizer.rules import Rule
from containerizer.sqlstore import SqlError, clean_remote, connect_args, effective_severity, parse_connection_string

from test_engine import web_app, write


# ---------------------------------------------------------------------------
# connection strings

def test_connection_string_parsing():
    d = parse_connection_string("Server=tcp:db.example.com,14330; Initial Catalog=Cz;User ID=scan;"
                                "Password={a;b}}c};Encrypt=yes")
    assert d == {"server": "tcp:db.example.com,14330", "initialcatalog": "Cz", "userid": "scan",
                 "password": "a;b}c", "encrypt": "yes"}


def test_tls_is_validated_by_default(monkeypatch):
    monkeypatch.delenv("CONTAINERIZER_SQL_PASSWORD", raising=False)
    a = connect_args("Server=tcp:db.example.com,14330;Database=Cz;User Id=scan;Password=x")
    assert (a["server"], a["port"], a["database"], a["user"]) == ("db.example.com", "14330", "Cz", "scan")
    assert a["encryption"] == "require" and a["_ca"] == "system"
    a = connect_args("Server=db;Database=Cz;User Id=scan;Password=x;TrustServerCertificate=yes")
    assert a["encryption"] == "require" and a["_ca"] is None and a["port"] == "1433"
    assert connect_args("Server=db;Database=Cz;User Id=scan;Password=x;Encrypt=no")["encryption"] == "off"
    assert connect_args("Server=db;Database=Cz;User Id=s;Password=x;CaFile=/etc/ca.pem")["_ca"] == "/etc/ca.pem"


def test_password_from_environment_wins(monkeypatch):
    monkeypatch.setenv("CONTAINERIZER_SQL_PASSWORD", "from-env")
    assert connect_args("Server=db;Database=Cz;User Id=s;Password=inline")["password"] == "from-env"


@pytest.mark.parametrize("cs, msg", [
    ("Database=Cz;User Id=s;Password=x", "Server"),
    ("Server=db;User Id=s;Password=x", "Database"),
    ("Server=db;Database=Cz;Password=x", "User Id"),
    ("Server=db\\SQLEXPRESS;Database=Cz;User Id=s;Password=x", "named instances"),
    ("Server=db;Database=Cz;User Id=s;Password=x;Encrypt=maybe", "yes or no"),
])
def test_bad_connection_strings(cs, msg, monkeypatch):
    monkeypatch.delenv("CONTAINERIZER_SQL_PASSWORD", raising=False)
    with pytest.raises(SqlError, match=msg):
        connect_args(cs)


def test_remote_urls_lose_credentials():
    assert clean_remote("https://user:ghp_secret@github.com/o/r.git") == "https://github.com/o/r"
    assert clean_remote("git@github.com:o/r.git") == "https://github.com/o/r"
    assert clean_remote("ssh://git@ssh.dev.azure.com:22/v3/org/p/r") == "https://ssh.dev.azure.com/v3/org/p/r"
    assert clean_remote("https://dev.azure.com/org/p/_git/r") == "https://dev.azure.com/org/p/_git/r"


def test_effective_severity_matches_assess():
    rule = Rule.__new__(Rule)
    for sev in ("info", "config", "refactor", "rewrite", "blocker"):
        rule.severity = sev
        for dormant in (False, True):
            for modes in ([], ["export"]):
                f = Finding(rule=rule, evidence=[], dormant=dormant, modes=modes)
                d = {"severity": sev, "dormant": dormant, "only_commands": modes}
                assert effective_severity(d) == f.severity


def test_schema_batches():
    b = sqlstore.schema_batches("shared_cz")
    text = "\n".join(b)
    assert len(b) > 15 and not any(re.match(r"(?im)^\s*GO\s*$", x) for x in b)
    assert "${" not in text and not re.search(r"\bdbo\.\w", text) and "[shared_cz].AuditLog" in text
    # the scanner may never write the columns people maintain
    grant = re.search(r"GRANT UPDATE ON \[shared_cz\]\.Application \(([^)]*)\) TO \[shared_cz_writer\]", text)[1]
    assert "ProductId" not in grant and "DisplayName" not in grant
    # nobody may rewrite the audit trail
    assert not re.search(r"GRANT [^;]*(UPDATE|DELETE)[^;]*AuditLog", text)
    # work estimates were removed (schema 16): no table or view has them, older databases drop them
    assert all(re.search(r"COL_LENGTH|DROP COLUMN|^\s*--", ln) for ln in text.splitlines() if "EffortDays" in ln)
    assert text.count("DROP COLUMN EffortDays") == 4


@pytest.mark.parametrize("bad", ["dbo", "sys", "a-b", "x;drop", "1abc", ""])
def test_schema_name_is_validated(bad, monkeypatch):
    monkeypatch.delenv("CONTAINERIZER_SQL_SCHEMA", raising=False)
    if bad == "":
        assert sqlstore.schema_name(bad) == "containerizer"
    else:
        with pytest.raises(SqlError):
            sqlstore.schema_name(bad)


def test_queries_use_the_configured_schema():
    c = sqlstore.Connection(None, "shared_cz")
    assert c.sql("SELECT * FROM cz.vApplicationLatest a JOIN cz.Product p") == \
        "SELECT * FROM [shared_cz].vApplicationLatest a JOIN [shared_cz].Product p"
    assert c.sql("SELECT x.cz.y, 'cz' FROM t") == "SELECT x.cz.y, 'cz' FROM t"
    assert connect_args("Server=db;Database=D;User Id=u;Password=p;Schema=shared_cz")["_schema"] == "shared_cz"


# ---------------------------------------------------------------------------
# web UI rendering and HTTP handler, with canned data

def _app(i, name, rating, bu=None, bid=None, product=None, pid=None):
    return {"ApplicationId": i, "ApplicationName": name, "ProductId": pid, "ProductName": product,
            "BusinessUnitId": bid, "BusinessUnitName": bu, "Rating": rating, "Score": 80,
            "Confidence": 0.9, "Summary": "s", "AssessedAt": datetime(2026, 10, 31), "Verified": False,
            "Components": 2, "MainObstacle": ""}


def overview_data():
    return {"apps": [_app(1, "<script>alert(1)</script>", "A", "Finance", 1, "Billing", 1),
                     _app(2, "ledger", "E", "Finance", 1, "Billing", 1),
                     _app(3, "orphan", "C")],
            "unmapped": {"Application": 1}}


def test_overview_groups_and_escapes():
    html = webui.render_overview(overview_data())
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert html.index("Finance") < html.index("Billing") < html.index("Not assigned to a business unit")
    assert "1 application(s) are not mapped to a product" in html
    assert "style=" not in html                       # the CSP allows no inline styles
    assert "/app/3" in html
    assert "Effort" not in html and "person-day" not in html     # work estimates were removed


def test_overview_business_unit_filter():
    html = webui.render_overview(overview_data(), bu_filter="none")
    assert "/app/3" in html and "/app/2" not in html


def test_overview_products_have_anchors():
    data = overview_data()
    data["apps"] += [_app(4, "pay", "A", "Sales", 2, "Billing", 9), _app(5, "web", "A", "Sales", 2, "Customer Portal <x>", 5)]
    html = webui.render_overview(data)
    assert "<h3 id='billing'>Billing" in html and "<h3 id='billing-2'>Billing" in html     # same name in another unit
    assert "<h3 id='customer-portal-x'>Customer Portal &lt;x&gt;" in html
    assert "<a class='anchor' href='#customer-portal-x' title='Link to this product'" in html
    assert "<h3 id='not-assigned-to-a-product'>" in html


def test_segmented_bar_is_proportional():
    svg = webui.segmented(Counter({"A": 3, "E": 1}), 4, "x")
    widths = [float(w) for w in re.findall(r"width='([\d.]+)'", svg)]
    assert widths[0] == pytest.approx(3 * widths[1], rel=0.01)


def application_data():
    return {"ApplicationId": 7, "ApplicationName": "billing", "BusinessUnitId": None, "BusinessUnitName": None,
            "ProductName": None, "Rating": "D", "Score": 40, "Confidence": 0.4, "Verified": True,
            "AssessedAt": datetime(2026, 10, 31), "Summary": "1 cannot run", "Description": None, "Owner": "Ops",
            "ProductOwner": None, "BusinessUnitOwner": None, "RepositoryUrl": "javascript:alert(1)",
            "SourcePath": ".", "SourceCommit": "abc",
            "components": [{"ComponentId": 1, "ComponentName": "Web", "ProjectPath": "src/Web/Web.csproj", "Role": "web",
                            "Verdict": "blocker", "VerdictText": "Not feasible", "TargetFramework": "net48",
                            "WindowsContainerOk": True, "VerifyStatus": "build-failed"}],
            "findings": [{"ComponentId": 1, "ComponentName": "Web", "RuleId": "com", "Severity": "blocker",
                          "Title": "Office automation", "Why": "COM", "Fix": "Use OpenXML", "Via": None,
                          "OnlyCommands": None, "Source": "curated",
                          "Refs": json.dumps(["https://learn.microsoft.com/x", "javascript:alert(1)"])}],
            "history": [{"AssessedAt": datetime(2026, 10, 31), "Rating": "D", "Score": 40}]}


def test_application_page():
    html = webui.render_application(application_data())
    assert "Effort" not in html and "person-day" not in html
    assert "Office automation" in html and "Use OpenXML" in html and "Main obstacles" in html
    assert "href='https://learn.microsoft.com/x'" in html
    assert "href='javascript" not in html             # only http(s) links
    assert "Low" in html and "confirmed by building and running" not in html   # its build failed
    assert "the build or run failed for 1 component" in html
    assert "stop-gap" not in html


class FakeConn:
    def __init__(self, data):
        self.data = data

    def cursor(self, as_dict=False):
        return FakeCursor(self.data)

    def close(self):
        pass


class FakeCursor:
    def __init__(self, data):
        self.data, self.rows = data, []

    def execute(self, sql, params=()):
        a = application_data()
        if "FROM cz.vApplicationLatest WHERE ApplicationId" in sql:
            self.rows = [a] if params[0] == 7 else []
        elif "FROM cz.vComponentLatest WHERE" in sql:
            self.rows = a["components"]
        elif "FROM cz.vFindingLatest WHERE ApplicationId" in sql:
            self.rows = a["findings"]
        elif "FROM cz.ApplicationAssessment" in sql:
            self.rows = a["history"]
        elif "FROM cz.vApplicationLatest" in sql:
            self.rows = overview_data()["apps"]
        else:
            self.rows = []

    def fetchall(self):
        return self.rows


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), webui.make_handler(lambda: FakeConn(None)))
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def _get(url, method="GET"):
    try:
        r = urllib.request.urlopen(urllib.request.Request(url, method=method), timeout=10)
        return r.status, dict(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()


def test_http_pages_and_headers(server):
    s, h, body = _get(server + "/")
    assert s == 200 and "Containerization readiness" in body
    assert "default-src 'none'" in h["Content-Security-Policy"] and h["X-Frame-Options"] == "DENY"
    assert h["Server"] == "containerizer"
    assert _get(server + "/app/7")[0] == 200
    assert _get(server + "/app/8")[0] == 404
    assert _get(server + "/app/x")[0] == 404
    assert _get(server + "/static/app.css")[1]["Content-Type"].startswith("text/css")
    assert _get(server + "/?bu=1%3BDROP")[0] == 200   # ignored, not passed anywhere
    assert _get(server + "/", "POST")[0] == 405


def test_http_errors_hide_details():
    def broken():
        raise RuntimeError("password=secret")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), webui.make_handler(broken))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        s, _, body = _get(f"http://127.0.0.1:{httpd.server_address[1]}/")
        assert s == 500 and "secret" not in body
    finally:
        httpd.shutdown()


# ---------------------------------------------------------------------------
# integration with a real SQL Server

ADMIN = os.environ.get("CONTAINERIZER_TEST_SQL")
needs_sql = pytest.mark.skipif(not ADMIN, reason="set CONTAINERIZER_TEST_SQL to run against SQL Server")


@pytest.fixture(scope="module")
def db():
    """A fresh database with the schema; yields its admin connection string."""
    name = "cztest_" + uuid.uuid4().hex[:8]
    cs = re.sub(r"(?i)(database|initial\s*catalog)\s*=[^;]*", f"Database={name}", ADMIN)
    sqlstore.create_database(cs)
    conn = sqlstore.connect(cs)
    sqlstore.init_schema(conn)
    sqlstore.init_schema(conn)        # idempotent
    for login, role in (("cz_t_reader", "reader"), ("cz_t_writer", "writer"), ("cz_t_editor", "admin")):
        sqlstore.create_login(conn, login, "Test-Passw0rd!x", role)
    conn.close()
    yield cs
    m = sqlstore.connect(re.sub(r"Database=\w+", "Database=master", cs), autocommit=True)
    m.cursor().execute(f"ALTER DATABASE [{name}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{name}]")
    m.close()


def _as(cs, login):
    return re.sub(r"(?i)(user\s*id|uid)\s*=[^;]*", f"User Id={login}", cs)


@needs_sql
def test_store_maps_components_and_keeps_human_mapping(db, tmp_path):
    web_app(tmp_path / "shop")
    write(tmp_path / "shop", "src/Worker/Worker.csproj", """
        <Project Sdk="Microsoft.NET.Sdk.Worker">
          <PropertyGroup><TargetFramework>net48</TargetFramework></PropertyGroup>
        </Project>""")
    write(tmp_path / "shop", "src/Worker/Program.cs", "class P { static void Main() { } }")
    a = assess(tmp_path / "shop")
    writer = _as(db, "cz_t_writer")
    ids = sqlstore.store_results(writer, [a], [tmp_path / "shop"], password="Test-Passw0rd!x")
    assert len(ids) == 1

    # a person maps the application, as an administrator does on the admin pages
    ed = sqlstore.connect(_as(db, "cz_t_editor"), password="Test-Passw0rd!x")
    ed.set_user("jane@example.com", "Jane Doe")
    cur = ed.cursor()
    cur.execute("INSERT cz.BusinessUnit (Name) VALUES (N'Retail')")
    cur.execute("INSERT cz.Product (Name, BusinessUnitId) SELECT N'Web shop', BusinessUnitId FROM cz.BusinessUnit WHERE Name = N'Retail'")
    cur.execute("UPDATE cz.Application SET ProductId = (SELECT ProductId FROM cz.Product WHERE Name = N'Web shop'), "
                "DisplayName = N'Web Shop' WHERE Name = N'shop'")
    ed.commit()
    with pytest.raises(Exception):
        cur.execute("UPDATE cz.ApplicationAssessment SET Rating = 'A'")
    with pytest.raises(Exception):
        cur.execute("DELETE cz.AuditLog")
    with pytest.raises(Exception):     # the signed-in user cannot be swapped on the same connection
        cur.execute("EXEC sp_set_session_context @key = N'containerizer.user', @value = N'mallory'")
    ed.close()

    # a second scan reuses the application and components and leaves the mapping alone
    sqlstore.store_results(writer, [a], [tmp_path / "shop"], password="Test-Passw0rd!x")
    rd = sqlstore.connect(_as(db, "cz_t_reader"), password="Test-Passw0rd!x")
    try:
        ov = webui.load_overview(rd)
        assert len(ov["apps"]) == 1
        app = ov["apps"][0]
        assert (app["ApplicationName"], app["ProductName"], app["BusinessUnitName"]) == ("Web Shop", "Web shop", "Retail")
        assert app["Rating"] == a.rating and app["Components"] == len(a.components)
        detail = webui.load_application(rd, app["ApplicationId"])
        assert {c["ProjectPath"] for c in detail["components"]} == {c.project.rel for c in a.components}
        # the migration plan's data: the deploy record (none: not deployed by a scan) and the ready count
        assert detail["deploys"] and detail["deploys"][0]["ScanStatus"] is None
        from containerizer.org import component_rating
        assert app["ReadyNow"] == sum(1 for c in a.components if c.tier == "server" and component_rating(a, c) == "A")
        assert len(detail["history"]) == 2
        assert "Web Shop" in webui.render_application(detail)
        assert "Retail" in webui.render_overview(ov)
        with pytest.raises(Exception):
            rd.cursor().execute("SELECT ReportJson FROM cz.ApplicationAssessment")
    finally:
        rd.close()
    adm = sqlstore.connect(db)
    cur = adm.cursor()
    cur.execute("SELECT COUNT(*) FROM cz.Application")
    assert cur.fetchone()[0] == 1
    cur.execute("SELECT COUNT(*) FROM cz.Component")
    assert cur.fetchone()[0] == len(a.components)
    # the audit trail names the person and the values before and after; the second scan added nothing
    cur = adm.cursor(as_dict=True)
    cur.execute("SELECT ChangedBy, ChangedByName, DbLogin, Via, TableName, Action, OldValues, NewValues FROM cz.AuditLog "
                "ORDER BY AuditId")
    log = cur.fetchall()
    assert [(r["TableName"], r["Action"], r["Via"]) for r in log] == [
        ("Application", "insert", "scan"), ("BusinessUnit", "insert", "admin UI"), ("Product", "insert", "admin UI"),
        ("Application", "update", "admin UI")]
    upd = log[-1]
    assert (upd["ChangedBy"], upd["ChangedByName"], upd["DbLogin"]) == ("jane@example.com", "Jane Doe", "cz_t_editor")
    assert json.loads(upd["OldValues"])["Product"] is None and json.loads(upd["NewValues"])["Product"] == "Web shop"
    assert log[0]["ChangedBy"] == "cz_t_writer"
    adm.close()


@needs_sql
def test_sandbox_deploy_view(db):
    """vSandboxDeploy (schema 39): the reader sees the sandbox switch and what the latest organization scan deployed
    and left out, per application (a whole repository, and the folders of a split one), never OrgRepository."""
    adm = sqlstore.connect(db)
    cur = adm.cursor()
    url, split_url = "https://git.example.com/x/loans", "https://git.example.com/x/mono"
    cur.execute("INSERT cz.Application (SourceKey, Name, RepositoryUrl, SourcePath) VALUES "
                "(%s, N'loans', %s, N'.'), (%s, N'one', %s, N'apps/one'), (%s, N'two', %s, N'apps/two'), "
                "(N'cli-only', N'cli-only', NULL, NULL)",
                (url + "#.", url, split_url + "#apps/one", split_url, split_url + "#apps/two", split_url))
    cur.execute("UPDATE cz.Application SET SandboxEnabled = 0 WHERE Name = N'two'")
    cur.execute("INSERT cz.OrgScan (Name, Provider, Organization, Registry) VALUES (N'deploy-view', N'github', N'x', N'r')")
    cur.execute("SELECT ScanId FROM cz.OrgScan WHERE Name = N'deploy-view'")
    scan = cur.fetchone()[0]
    whole = {"components": [{"component": "Portal", "project": "src/Portal/Portal.csproj"}],
             "excluded": [{"component": "Api", "reason": "rated D (blocker)", "detail": "Image build, the end of its log:\nnpm ERR!"}],
             "lab_services": {"needed": {"rabbitmq": ["Portal"]}, "provided": [], "missing": ["rabbitmq"]}}
    split = {"apps": [{"folder": "apps/one", "source_key": split_url + "#apps/one", "status": "deployed",
                       "lab_services": {"needed": {"sftp": ["Web"]}, "provided": [], "missing": ["sftp"]}},
                      {"folder": "apps/two", "source_key": split_url + "#apps/two", "status": "sandbox-off"}],
             "components": [{"component": "Web", "project": "Web/Web.csproj", "application": "apps/one"}],
             "excluded": [{"component": "apps/one: Tape", "reason": "keeps local state"}]}
    for name, u, sp, detail in (("loans", url, None, whole), ("mono", split_url, "apps/*", split)):
        cur.execute("INSERT cz.OrgRepository (ScanId, ProjectName, Name, CloneUrl, RepositoryUrl, SplitPath, LastStatus, "
                    "LastScannedAt, LastDetail) VALUES (%s, N'_', %s, %s, %s, %s, N'deployed', SYSUTCDATETIME(), %s)",
                    (scan, name, u, u, sp, json.dumps(detail)))
    adm.commit()
    adm.close()
    adm = sqlstore.connect(db)
    c2 = adm.cursor()
    ids = {}
    for n in ("loans", "one", "two", "cli-only"):
        c2.execute("SELECT ApplicationId FROM cz.Application WHERE Name = %s", (n,))
        ids[n] = c2.fetchone()[0]
    adm.close()
    from containerizer.migrationplan import load_deploys
    rd = sqlstore.connect(_as(db, "cz_t_reader"), password="Test-Passw0rd!x")
    try:
        rows = {n: load_deploys(rd, i) for n, i in ids.items()}
        kinds = lambda n: sorted((r["Kind"], r["ComponentName"], r["Reason"]) for r in rows[n] if r["Kind"])   # noqa: E731
        assert kinds("loans") == [("deployed", "Portal", None), ("excluded", "Api", "rated D (blocker)")]
        assert next(r["ProjectPath"] for r in rows["loans"] if r["Kind"] == "deployed") == "src/Portal/Portal.csproj"
        assert kinds("one") == [("deployed", "Web", None), ("excluded", "Tape", "keeps local state")]
        assert next(r["Detail"] for r in rows["loans"] if r["Kind"] == "excluded").endswith("npm ERR!")    # What failed
        assert next(r["Detail"] for r in rows["one"] if r["Kind"] == "excluded") is None
        # the application's lab services: the whole repository's, and a split one's own (schema of 0.16.1)
        assert json.loads(rows["loans"][0]["LabServices"])["missing"] == ["rabbitmq"]
        assert json.loads(rows["one"][0]["LabServices"])["needed"] == {"sftp": ["Web"]}
        assert rows["two"][0]["LabServices"] is None
    finally:
        rd.close()
    # the other direction, for Admin -> Lab services (the admin login): per service, the applications that need it
    from containerizer import admin_lab
    ed = sqlstore.connect(_as(db, "cz_t_editor"), password="Test-Passw0rd!x")
    try:
        by = admin_lab.needed_by(ed)
        assert by == {"rabbitmq": [{"id": ids["loans"], "name": "loans", "components": ["Portal"], "provided": False}],
                      "sftp": [{"id": ids["one"], "name": "one", "components": ["Web"], "provided": False}]}
        html = admin_lab.needed_by_html(by, {"rabbitmq": True})
        assert f"<a href='/app/{ids['loans']}'>loans</a>" in html and "on · 1 application" in html and "Without it" in html
    finally:
        ed.close()
    rd = sqlstore.connect(_as(db, "cz_t_reader"), password="Test-Passw0rd!x")
    try:
        pass
        assert kinds("two") == [] and not rows["two"][0]["SandboxEnabled"] and rows["two"][0]["ScanStatus"] == "sandbox-off"
        assert rows["one"][0]["ScanStatus"] == "deployed" and rows["one"][0]["SandboxEnabled"]
        assert len(rows["cli-only"]) == 1 and rows["cli-only"][0]["ScanStatus"] is None
        with pytest.raises(Exception):
            rd.cursor().execute("SELECT LastDetail FROM cz.OrgRepository")
    finally:
        rd.close()


@needs_sql
def test_import_json(db, tmp_path):
    web_app(tmp_path / "importme", code='var t = Type.GetTypeFromProgID("Excel.Application");')
    a = assess(tmp_path / "importme")
    f = tmp_path / "assessment.json"
    f.write_text(json.dumps([sqlstore.assessment_doc(a)], default=str))
    sqlstore.import_json(_as(db, "cz_t_writer"), [f], key_prefix="https://git.example.com/x#", password="Test-Passw0rd!x")
    rd = sqlstore.connect(_as(db, "cz_t_reader"), password="Test-Passw0rd!x")
    cur = rd.cursor(as_dict=True)
    cur.execute("SELECT Rating FROM cz.vApplicationLatest WHERE ScanName = N'importme'")  # schema from the connection
    assert cur.fetchone()["Rating"] == "E"
    cur.execute("SELECT COUNT(*) AS N FROM cz.vFindingLatest WHERE ApplicationName = N'importme' AND Severity = 'blocker'")
    assert cur.fetchone()["N"] >= 1
    # migration assistant: the plan, readable by the UI login (the AI agent prompt is stored, not shown)
    cur.execute("SELECT ApplicationId FROM cz.vApplicationLatest WHERE ScanName = N'importme'")
    app_id = cur.fetchone()["ApplicationId"]
    migs = webui.load_migrations(rd, app_id)
    assert len(migs) == 1 and migs[0]["ItemCount"] >= 1
    assert "replace-office-automation" in migs[0]["PlanJson"]
    cur.execute("SELECT AgentPrompt FROM cz.vComponentMigrationLatest WHERE ApplicationId = %s", (app_id,))
    assert cur.fetchone()["AgentPrompt"].startswith("# Task: make `Web`")
    html = webui.render_application(webui.load_application(rd, app_id))
    assert "Migration assistant" in html and "Prompt for an AI coding agent" not in html
    rd.close()


@needs_sql
def test_member_puts_a_login_the_dba_made_in_its_role(db):
    """External database with CZ_SQL_LOGINS=existing: the owner only adds the logins to the roles (idempotent)."""
    login = "cz_t_dba_" + uuid.uuid4().hex[:6]
    m = sqlstore.connect(re.sub(r"Database=\w+", "Database=master", db), autocommit=True)
    m.cursor().execute(f"CREATE LOGIN [{login}] WITH PASSWORD = N'Dba-Passw0rd!x'")
    m.close()
    try:
        conn = sqlstore.connect(db)
        sqlstore.add_member(conn, login, "reader")
        sqlstore.add_member(conn, login, "reader")
        with pytest.raises(SqlError):
            sqlstore.add_member(conn, login, "owner")
        conn.close()
        rd = sqlstore.connect(_as(db, login), password="Dba-Passw0rd!x")
        try:
            assert isinstance(webui.load_overview(rd), dict)
            with pytest.raises(Exception):
                rd.cursor().execute("INSERT cz.BusinessUnit (Name) VALUES (N'x')")
        finally:
            rd.close()
        # the database moved to another server (a restored backup): the login there has another SID
        m = sqlstore.connect(re.sub(r"Database=\w+", "Database=master", db), autocommit=True)
        m.cursor().execute(f"DROP LOGIN [{login}]; CREATE LOGIN [{login}] WITH PASSWORD = N'Dba-Passw0rd!y'")
        m.close()
        conn = sqlstore.connect(db)
        sqlstore.add_member(conn, login, "reader")
        conn.close()
        sqlstore.connect(_as(db, login), password="Dba-Passw0rd!y").close()
    finally:
        m = sqlstore.connect(re.sub(r"Database=\w+", "Database=master", db), autocommit=True)
        m.cursor().execute(f"DROP LOGIN [{login}]")
        m.close()


@needs_sql
def test_create_login_relinks_the_user_of_a_restored_database(db):
    """A database restored on another server keeps its users with the old server's login SIDs: db init
    (create_login) links them to the logins of this server again, so the web UI and the worker can sign in."""
    conn = sqlstore.connect(db)
    sqlstore.create_login(conn, "cz_t_moved", "Test-Passw0rd!x", "reader")
    m = sqlstore.connect(re.sub(r"Database=\w+", "Database=master", db), autocommit=True)
    m.cursor().execute("DROP LOGIN [cz_t_moved]")        # the user stays: orphaned, as after a restore elsewhere
    m.close()
    sqlstore.create_login(conn, "cz_t_moved", "Test-Passw0rd!x", "reader")
    conn.close()
    r = sqlstore.connect(_as(db, "cz_t_moved"), password="Test-Passw0rd!x")
    cur = r.cursor()
    cur.execute("SELECT COUNT(*) FROM cz.vApplicationLatest")   # signed in, and the database's grants apply
    assert cur.fetchone()[0] >= 0
    r.close()


def test_connections_name_the_part_of_containerizer(monkeypatch):
    """SQL Server sees which part of Containerizer a session belongs to (program_name): containerizer-<command>
    or the agent; CONTAINERIZER_SQL_APP_NAME and Application Name= in the connection string override it."""
    from containerizer import cli
    monkeypatch.delenv("CONTAINERIZER_SQL_APP_NAME", raising=False)
    monkeypatch.setattr(sqlstore, "APP_ROLE", "")
    cs = "Server=db;Database=D;User Id=u;Password=p"
    assert connect_args(cs)["appname"] == "containerizer"
    monkeypatch.setattr(sqlstore, "APP_ROLE", "worker")
    assert connect_args(cs)["appname"] == "containerizer-worker"
    monkeypatch.setenv("CONTAINERIZER_SQL_APP_NAME", "cz-prod-web")
    assert connect_args(cs)["appname"] == "cz-prod-web"
    assert connect_args(cs + ";Application Name=mine")["appname"] == "mine"
    monkeypatch.delenv("CONTAINERIZER_SQL_APP_NAME")
    seen = {}
    monkeypatch.setattr(cli, "_run_cmd", lambda args: seen.setdefault("role", sqlstore.APP_ROLE) and 0)
    cli.main(["db", "init"])
    assert seen["role"] == "db"


def test_lab_connection_strings_name_the_app():
    from containerizer import labservices as L
    c = {"host": "h", "port": "1433", "database": "shop_web", "username": "shop_web", "password": "x"}
    assert L.connection_string("sqlserver", c).endswith(";Application Name=shop_web")
    assert "Application Name=shop_web" in L.connection_string("postgres", {**c, "port": "5432"})
    assert "Application Name" not in L.connection_string("mysql", {**c, "port": "3306"})   # MySql.Data refuses it
    from containerizer import devdb
    assert "Application Name={database}" in devdb.CONNECTION["sqlserver"]


@needs_sql
def test_developers_and_one_product_per_project(db):
    """The worker's login stores commit authors and maps projects to products (AutoMapProjects) but cannot map
    applications itself; administrators set business units and change a project's product (developers.py,
    admin_developers.py)."""
    from containerizer import admin_developers, developers
    pw = "Test-Passw0rd!x"
    ed = sqlstore.connect(_as(db, "cz_t_editor"), password=pw)
    wr = sqlstore.connect(_as(db, "cz_t_writer"), password=pw)
    try:
        c = ed.cursor()
        c.execute("INSERT cz.OrgScan (Name, Provider, Organization, Registry) VALUES (N'dev-scan', N'azure-devops', N'contoso', N'r')")
        c.execute("INSERT cz.BusinessUnit (Name) VALUES (N'Dev BU')")
        ed.commit()
        cur = ed.cursor(as_dict=True)
        cur.execute("SELECT ScanId FROM cz.OrgScan WHERE Name = N'dev-scan'")
        scan = cur.fetchone()["ScanId"]
        cur.execute("SELECT BusinessUnitId FROM cz.BusinessUnit WHERE Name = N'Dev BU'")
        bu = cur.fetchone()["BusinessUnitId"]
        w = wr.cursor()
        w.execute("INSERT cz.OrgProject (ScanId, Name) VALUES (%s, N'DevProj')", (scan,))
        url = "https://dev.azure.com/contoso/DevProj/_git/dev-api"
        w.execute("INSERT cz.OrgRepository (ScanId, ProjectName, Name, CloneUrl, RepositoryUrl) VALUES (%s, N'DevProj', N'dev-api', %s, %s)",
                  (scan, url, url))
        w.execute("INSERT cz.Application (SourceKey, Name, RepositoryUrl) VALUES (%s, N'dev-api', %s)", (url + "#.", url))
        wr.commit()
        wc = wr.cursor(as_dict=True)
        wc.execute("SELECT RepositoryId FROM cz.OrgRepository WHERE ScanId = %s", (scan,))
        rid = wc.fetchone()["RepositoryId"]

        a = developers.Authors()
        a.add("Dev.One@example.com", "Dev One", datetime(2026, 11, 1, 10))
        a.add("dev.two@example.com", "Dev Two", datetime(2026, 11, 2, 10))
        now = datetime(2026, 11, 12)
        developers.store(wr, rid, a, now, developers._developers(wr))
        b = developers.Authors()
        b.add("dev.one@example.com", "Dev One", datetime(2026, 10, 1))        # older: the date stays
        developers.store(wr, rid, b, now, developers._developers(wr))
        wc.execute("SELECT d.Email, dr.Commits, dr.LastCommitAt FROM cz.DeveloperRepository dr "
                   "JOIN cz.Developer d ON d.DeveloperId = dr.DeveloperId WHERE dr.RepositoryId = %s ORDER BY d.Email", (rid,))
        assert [(r["Email"], r["Commits"], r["LastCommitAt"]) for r in wc.fetchall()] == [
            ("dev.one@example.com", 1, datetime(2026, 11, 1, 10)), ("dev.two@example.com", 0, datetime(2026, 11, 2, 10))]
        with pytest.raises(Exception):                         # the worker never maps applications itself
            wr.cursor().execute("UPDATE cz.Application SET ProductId = NULL WHERE SourceKey = %s", (url + "#.",))
        wr.rollback()

        developers.auto_map(wr, log=lambda m: (_ for _ in ()).throw(AssertionError(m)))
        developers.auto_map(wr)                                # idempotent
        cur.execute("SELECT a.ProductId, a.ProductAutoAt, p.Name FROM cz.Application a JOIN cz.Product p ON p.ProductId = a.ProductId "
                    "WHERE a.SourceKey = %s", (url + "#.",))
        row = cur.fetchone()
        assert row["Name"] == "DevProj" and row["ProductAutoAt"] is not None
        cur.execute("SELECT COUNT(*) AS n FROM cz.Product WHERE Name = N'DevProj'")
        assert cur.fetchone()["n"] == 1
        cur.execute("SELECT TOP (1) Via FROM cz.AuditLog WHERE TableName = N'Product' AND RowName = N'DevProj' "
                    "ORDER BY AuditId")
        assert cur.fetchone()["Via"] == "scan"

        ed.set_user("john.doe@example.com", "John Doe")
        cur.execute("SELECT DeveloperId FROM cz.Developer WHERE Email = N'dev.one@example.com'")
        did = str(cur.fetchone()["DeveloperId"])
        r = admin_developers.save(ed, {"d": [did], f"was-{did}": ["|0"], f"bu-{did}": [str(bu)]})
        assert r.status == 303
        m = admin_developers.load(ed)
        assert m.repo_suggestions()[rid].bu == bu
        assert m.product_suggestions()[row["ProductId"]][0].bu == bu
        cur.execute("SELECT ProjectId FROM cz.OrgProject WHERE ScanId = %s", (scan,))
        pid = cur.fetchone()["ProjectId"]
        c.execute("INSERT cz.Product (Name, BusinessUnitId) VALUES (N'Dev product', %s)", (bu,))
        ed.commit()
        cur.execute("SELECT ProductId FROM cz.Product WHERE Name = N'Dev product'")
        new = cur.fetchone()["ProductId"]
        admin_developers.project(ed, {"ProjectId": [str(pid)], "Product": [str(new)]})
        cur.execute("SELECT ProductId FROM cz.Application WHERE SourceKey = %s", (url + "#.",))
        assert cur.fetchone()["ProductId"] == new                # mapped automatically: follows the project
        cur.execute("SELECT TOP (1) ChangedBy FROM cz.AuditLog WHERE TableName = N'OrgProject' ORDER BY AuditId DESC")
        assert cur.fetchone()["ChangedBy"] == "john.doe@example.com"
    finally:
        ed.close()
        wr.close()


FORGOTTEN_REFS = {"Component", "ApplicationAssessment", "ComponentAssessment", "Finding", "SandboxCheck", "SandboxIdpClient",
                  "DevDatabase", "LlmJob", "LlmHeavyWindow", "EgressDecision", "ComponentLink", "DatabaseEdit",
                  "ComponentMigration", "InventoryItem",
                  "ComponentVerifyLog"}     # with its ComponentAssessment (ON DELETE CASCADE, schema 61)


@needs_sql
def test_forget_application_and_external_ids(db, tmp_path):
    """cz.ForgetApplication deletes what refers to the application (every foreign key to it is one it handles) and
    disables its repository; cz.AddRepositoryApplication adds an application for a declared external ID, which the
    scan then adopts by its SourceKey (admin_forget.py, appmeta.py)."""
    conn = sqlstore.connect(db)
    cur = conn.cursor(as_dict=True)
    cur.execute("SELECT DISTINCT OBJECT_NAME(fk.parent_object_id) AS T FROM sys.foreign_keys fk "
                "WHERE fk.referenced_object_id IN (OBJECT_ID(N'cz.Application'), OBJECT_ID(N'cz.Component'), "
                "OBJECT_ID(N'cz.ApplicationAssessment'), OBJECT_ID(N'cz.ComponentAssessment'))")
    refs = {r["T"] for r in cur.fetchall()}
    conn.close()
    assert refs and refs <= FORGOTTEN_REFS, f"ForgetApplication does not handle {refs - FORGOTTEN_REFS}"

    app_dir = tmp_path / "forget-me"
    web_app(app_dir)
    a = assess(app_dir)
    pw = "Test-Passw0rd!x"
    [assessment] = sqlstore.store_results(_as(db, "cz_t_writer"), [a], [app_dir], password=pw)
    ed = sqlstore.connect(_as(db, "cz_t_editor"), password=pw)
    wr = sqlstore.connect(_as(db, "cz_t_writer"), password=pw)
    try:
        ed.set_user("john.doe@example.com", "John Doe")
        cur = ed.cursor(as_dict=True)
        cur.execute("SELECT p.ApplicationId, p.Name, p.SourceKey, p.RepositoryUrl FROM cz.ApplicationAssessment x "
                    "JOIN cz.Application p ON p.ApplicationId = x.ApplicationId WHERE x.AssessmentId = %s", (assessment,))
        app = cur.fetchone()
        own = sqlstore.connect(db)
        o = own.cursor()
        o.execute("INSERT cz.SandboxCheck (ApplicationId, Status, Namespace) VALUES (%s, N'healthy', N'forget-me')",
                  (app["ApplicationId"],))
        o.execute("INSERT cz.LlmUsage (ApplicationId, SourceKey, Feature, Model, InputTokens, OutputTokens) "
                  "VALUES (%s, %s, N'review', N'm', 1, 1)", (app["ApplicationId"], app["SourceKey"]))
        own.commit()
        own.close()
        w = wr.cursor()
        url = app["RepositoryUrl"] or "https://git.example.com/x/forget-me"
        c = ed.cursor()
        c.execute("INSERT cz.OrgScan (Name, Provider, Organization, Registry) VALUES (N'forget-scan', N'github', N'x', N'r')")
        ed.commit()
        cur.execute("SELECT ScanId FROM cz.OrgScan WHERE Name = N'forget-scan'")
        scan = cur.fetchone()["ScanId"]
        w.execute("INSERT cz.OrgRepository (ScanId, ProjectName, Name, CloneUrl, RepositoryUrl, ExternalAppId) "
                  "VALUES (%s, N'_', N'forget-me', %s, %s, N'APP-1')", (scan, url, url))
        w.execute("INSERT cz.OrgRepository (ScanId, ProjectName, Name, CloneUrl, RepositoryUrl, AppName, ExternalAppId) "
                  "VALUES (%s, N'_', N'not-assessed', N'https://git.example.com/x/na', N'https://git.example.com/x/na', "
                  "N'not-assessed', N'APP-2')", (scan,))
        wr.commit()
        if not app["RepositoryUrl"]:                # a folder without a remote: give it the repository's URL
            conn = sqlstore.connect(db)
            conn.cursor().execute("UPDATE cz.Application SET RepositoryUrl = %s WHERE ApplicationId = %s", (url, app["ApplicationId"]))
            conn.commit()
            conn.close()

        from containerizer import appmeta
        assert [r["Name"] for r in appmeta.proposals(ed)] == ["forget-me", "not-assessed"]
        appmeta.link(ed, {"ApplicationId": [str(app["ApplicationId"])], "ExternalId": ["APP-1"]})
        r = appmeta.add(ed, {"RepositoryId": [str(next(x["RepositoryId"] for x in appmeta.proposals(ed)))]})
        assert r.status == 303
        cur.execute("SELECT SourceKey, Name, ExternalId FROM cz.Application WHERE ExternalId = N'APP-2'")
        assert cur.fetchone() == {"SourceKey": "https://git.example.com/x/na#", "Name": "not-assessed", "ExternalId": "APP-2"}
        assert appmeta.proposals(ed) == []

        cur.execute("EXEC cz.ForgetApplication @ApplicationId = %s, @Namespace = N'forget-me', @Note = N'forgotten by test'",
                    (app["ApplicationId"],))
        ed.commit()
        own = sqlstore.connect(db)
        oc = own.cursor(as_dict=True)
        for t, col in (("Application", "ApplicationId"), ("Component", "ApplicationId"), ("ApplicationAssessment", "ApplicationId"),
                       ("SandboxCheck", "ApplicationId"), ("LlmUsage", "ApplicationId")):
            oc.execute(f"SELECT COUNT(*) AS n FROM cz.{t} WHERE {col} = %s", (app["ApplicationId"],))
            assert oc.fetchone()["n"] == 0, t
        oc.execute("SELECT COUNT(*) AS n FROM cz.Finding WHERE AssessmentId = %s", (assessment,))
        assert oc.fetchone()["n"] == 0
        own.close()
        cur.execute("SELECT AdminState, AdminNote FROM cz.OrgRepository WHERE ScanId = %s AND Name = N'forget-me'", (scan,))
        assert cur.fetchone() == {"AdminState": "disabled", "AdminNote": "forgotten by test"}
        cur.execute("SELECT TOP (1) Action, ChangedBy FROM cz.AuditLog WHERE TableName = N'Application' AND RowId = %s "
                    "ORDER BY AuditId DESC", (app["ApplicationId"],))
        assert cur.fetchone() == {"Action": "delete", "ChangedBy": "john.doe@example.com"}
        with pytest.raises(Exception):              # the scan's login cannot forget
            wr.cursor().execute("EXEC cz.ForgetApplication @ApplicationId = 1")
        wr.rollback()
    finally:
        ed.close()
        wr.close()


@needs_sql
def test_a_migrated_application_is_on_the_results_pages(db):
    """A repository moved from its own Dockerfiles (replatform.py) has no source assessment: the migration's own entry
    makes the application, one component per container (A) or left out (B), and its sandbox checks attach to it."""
    from containerizer import org as orgmod, replatform
    res = orgmod.RepoResult(provider="github", org="acme", project="_", repo="site", status="deployed", app="site")
    res.migration = {"platforms": ["dockerfile"], "descriptors": ["web/Dockerfile"]}
    res.components = [{"component": "web", "image": "reg/site/web:1", "role": "web", "project": "web/Dockerfile"}]
    res.excluded = [{"component": "test", "reason": "security gate: does not run with the hardened pod security context: "
                                                    "nginx: [emerg] mkdir() failed", "detail": "Run with ..."}]
    doc = replatform.assessment(res)
    assert doc["rating"] == "B" and "its Dockerfiles" in doc["summary"] and "1 container deployed, 1 not" in doc["summary"]
    writer = _as(db, "cz_t_writer")
    conn = sqlstore.connect(writer, "Test-Passw0rd!x")
    try:
        key = "https://github.com/acme/site#"
        sqlstore.store_assessment(conn, doc, {"key": key, "repository_url": "https://github.com/acme/site", "path": "."})
        cur = conn.cursor(as_dict=True)
        cur.execute("SELECT a.Name, l.Rating FROM cz.Application a JOIN cz.vApplicationLatest l "
                    "ON l.ApplicationId = a.ApplicationId WHERE a.SourceKey = %s", (key,))
        assert cur.fetchone() == {"Name": "site", "Rating": "B"}
        n, missing = sqlstore.store_sandbox_checks(conn, {"components": [
            {"source_key": key, "project": "web/Dockerfile", "component": "web", "status": "healthy"}]})
        assert (n, missing) == (1, 0)
    finally:
        conn.close()
    res.excluded = []
    assert replatform.assessment(res)["rating"] == "A"


def test_the_whole_logs_of_a_failed_verification(tmp_path):
    """Each attempt keeps its own log; a failed component's are stored whole (secrets masked) and downloaded from
    the results page by administrators and operators."""
    import gzip
    from types import SimpleNamespace
    from containerizer import verifylog
    (tmp_path / "build-1.log").write_text("#9 npm error gyp ERR! stack Error: getaddrinfo EAI_AGAIN nodejs.org\n")
    (tmp_path / "build-2.log").write_text("x" * 50 + "\nhttps://user:hunter2secret@feed.example/npm/ failed\n")
    (tmp_path / "run-2.log").write_text("Unhandled exception\n")
    (tmp_path / "build-7.log").write_text("of an earlier scan's attempt: not in this result\n")
    v = {"status": "run-failed", "log_dir": str(tmp_path), "attempts": [
        {"attempt": 1, "stage": "build", "rule": "build-x", "outcome": "retry"}, {"attempt": 2, "stage": "run", "status": "unexplained"}]}
    logs = sqlstore.verify_logs(v)
    assert [(x["attempt"], x["stage"]) for x in logs] == [(1, "build"), (2, "build"), (2, "run")]
    assert "EAI_AGAIN nodejs.org" in gzip.decompress(logs[0]["gz"]).decode()
    assert "hunter2secret" not in gzip.decompress(logs[1]["gz"]).decode() and not logs[1]["truncated"]
    assert sqlstore.verify_logs({**v, "status": "ok"}) == [] and sqlstore.verify_logs({**v, "log_dir": str(tmp_path / "gone")}) == []
    old = sqlstore.VERIFY_LOG_MAX
    sqlstore.VERIFY_LOG_MAX = 20
    try:
        cut = sqlstore.verify_logs(v)[0]
        assert cut["truncated"] and cut["chars"] == 20 and gzip.decompress(cut["gz"]).decode().endswith("nodejs.org\n")
    finally:
        sqlstore.VERIFY_LOG_MAX = old

    class Cur:
        def __init__(self, rows):
            self.rows, self.sql = rows, []

        def execute(self, sql, params=()):
            self.sql.append((sql, params))

        def fetchone(self):
            return self.rows.pop(0) if self.rows else None

        def fetchall(self):
            return self.rows
    cur = Cur([(None,)])                                           # a database before schema 61: nothing stored
    assert sqlstore.store_verify_logs(cur, 5, 9, v) == 0 and len(cur.sql) == 1
    cur = Cur([(1234,)])
    assert sqlstore.store_verify_logs(cur, 5, 9, v) == 3
    assert "DELETE cz.ComponentVerifyLog WHERE ComponentId" in cur.sql[1][0] and cur.sql[1][1] == (9, 5)
    assert [p[2:4] for s, p in cur.sql[2:]] == [(1, "build"), (2, "build"), (2, "run")]

    # the links, and the download
    html = verifylog.links_html([{"stage": "build", "attempt": 1, "chars": 300000, "truncated": False,
                                  "url": "/admin/verify-log/5/9/build-1.log"}])
    assert "href='/admin/verify-log/5/9/build-1.log'>build, attempt 1</a>" in html and "293 KB" in html
    assert verifylog.links_html(None) == ""
    adm = SimpleNamespace(_shell=lambda s, a, title, tab, body, flash="": title)
    row = {"LogGz": logs[0]["gz"], "ComponentName": "interferencia", "ApplicationName": "Integr HO / angular"}
    conn = SimpleNamespace(cursor=lambda as_dict=False: Cur([row]))
    op = SimpleNamespace(admin=False, operator=True)
    r = verifylog.route(adm, conn, None, op, "GET", ["verify-log", "5", "9", "build-1.log"])
    assert r.status == 200 and b"EAI_AGAIN nodejs.org" in r.body and r.ctype.startswith("text/plain")
    assert ("Content-Disposition", 'attachment; filename="Integr-HO-angular-interferencia-build-1.log"') in r.headers
    for parts in (["verify-log", "5", "9", "build-1.txt"], ["verify-log", "5", "x", "build-1.log"],
                  ["verify-log", "5", "9", "../build-1.log"], ["verify-log", "5", "9"]):
        assert verifylog.route(adm, conn, None, op, "GET", parts).status == 404
    assert verifylog.route(adm, conn, None, op, "POST", ["verify-log", "5", "9", "build-1.log"]).status == 404
    nobody = SimpleNamespace(admin=False, operator=False)
    assert verifylog.route(adm, conn, None, nobody, "GET", ["verify-log", "5", "9", "build-1.log"]).status == 403
    assert verifylog.route(adm, SimpleNamespace(cursor=lambda as_dict=False: Cur([])), None, op, "GET",
                           ["verify-log", "5", "9", "build-1.log"]).status == 404

    # the Dockerfile and the build command of an attempt: the start of its stored build log, shown on their own
    assert verifylog.route(adm, conn, None, op, "GET", ["verify-log", "5", "9", "dockerfile-1.txt"]).status == 404   # none kept
    (tmp_path / "dockerfile-1.log").write_text(verifylog.header(
        "docker build --build-arg HTTPS_PROXY=http://user:hunter2secret@proxy:3128 -f Dockerfile -t x '<the repository>'",
        "FROM node:24 AS build\nRUN npm run 'build-imagine'\n"))
    with_head = sqlstore.verify_logs(v)
    text = gzip.decompress(with_head[0]["gz"]).decode()
    assert text.startswith(verifylog.H_CMD + "\ndocker build") and "hunter2secret" not in text
    assert text.endswith("EAI_AGAIN nodejs.org\n") and with_head[0]["chars"] == len(text)
    assert not gzip.decompress(with_head[1]["gz"]).decode().startswith(verifylog.H_CMD)       # attempt 2 kept none
    assert verifylog._has_header(with_head[0]["gz"][:600]) and not verifylog._has_header(logs[0]["gz"][:600])
    assert not verifylog._has_header(None) and not verifylog._has_header(b"not gzip")
    conn = SimpleNamespace(cursor=lambda as_dict=False: Cur([{**row, "LogGz": with_head[0]["gz"]}]))
    r = verifylog.route(adm, conn, None, op, "GET", ["verify-log", "5", "9", "dockerfile-1.txt"])
    body = r.body.decode()
    assert r.status == 200 and "RUN npm run 'build-imagine'" in body and "EAI_AGAIN" not in body and verifylog.H_OUT not in body
    assert not any(k == "Content-Disposition" for k, _ in r.headers) and r.ctype.startswith("text/plain")
    assert verifylog.route(adm, conn, None, nobody, "GET", ["verify-log", "5", "9", "dockerfile-1.txt"]).status == 403
    html = verifylog.links_html([{"stage": "build", "attempt": 1, "chars": 3000, "truncated": False, "url": "/u",
                                  "dockerfile": "/admin/verify-log/5/9/dockerfile-1.txt"},
                                 {"stage": "run", "attempt": 1, "chars": 3000, "truncated": False, "url": "/u2", "dockerfile": ""}])
    assert html.count("dockerfile-1.txt") == 1 and "Dockerfile and build command" in html


@needs_sql
def test_verify_logs_in_sql_server(db, tmp_path):
    """Schema 61: the writer stores a failed component's logs (the latest scan's only), the admin login reads them,
    the reader role cannot."""
    import gzip
    web_app(tmp_path / "logs-app")
    a = assess(tmp_path / "logs-app")
    logs = tmp_path / "work"
    logs.mkdir()
    (logs / "build-1.log").write_text("error CS0246: first scan\n")
    a.verification = [{"app": a.name, "component": a.components[0].name, "status": "build-failed", "log_dir": str(logs),
                       "attempts": [{"attempt": 1, "stage": "build", "status": "unexplained", "log_tail": "error CS0246"}]}]
    writer = _as(db, "cz_t_writer")
    first = sqlstore.store_results(writer, [a], [tmp_path / "logs-app"], password="Test-Passw0rd!x")[0]
    (logs / "build-1.log").write_text("error CS0246: second scan\n")
    second = sqlstore.store_results(writer, [a], [tmp_path / "logs-app"], password="Test-Passw0rd!x")[0]
    adm = sqlstore.connect(_as(db, "cz_t_editor"), password="Test-Passw0rd!x")
    try:
        cur = adm.cursor(as_dict=True)
        cur.execute("SELECT AssessmentId, Attempt, Stage, Chars, LogGz FROM cz.ComponentVerifyLog")
        rows = cur.fetchall()
        assert [(r["AssessmentId"], r["Attempt"], r["Stage"]) for r in rows] == [(second, 1, "build")] and first != second
        assert gzip.decompress(bytes(rows[0]["LogGz"])).decode() == "error CS0246: second scan\n"
    finally:
        adm.close()
    reader = sqlstore.connect(_as(db, "cz_t_reader"), password="Test-Passw0rd!x")
    try:
        with pytest.raises(Exception, match="(?i)permission"):
            reader.cursor().execute("SELECT COUNT(*) FROM cz.ComponentVerifyLog")
    finally:
        reader.close()
