"""Components and applications not in use (disabledparts.py)."""
from containerizer import disabledparts as dp
from containerizer.assess import assess
from containerizer.admin_scans import _parts_section

WEB = '''<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>'''
SVC = '''<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>
<ItemGroup><PackageReference Include="System.DirectoryServices" Version="8.0.0" /></ItemGroup></Project>'''
WIN = '''<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>WinExe</OutputType><TargetFramework>net8.0-windows</TargetFramework>
<UseWindowsForms>true</UseWindowsForms></PropertyGroup></Project>'''


def _app(root):
    for n, x in (("Web", WEB), ("Old", SVC), ("Win", WIN)):
        (root / n).mkdir(parents=True)
        (root / n / f"{n}.csproj").write_text(x)
        (root / n / "Program.cs").write_text("var b = WebApplication.CreateBuilder(args); b.Build().Run();"
                                             if n != "Win" else "class P { static void Main() {} }")
    (root / "Old" / "Ad.cs").write_text("using System.DirectoryServices; class A { DirectoryEntry e = new DirectoryEntry(\"LDAP://x\"); }")
    return root


def test_a_component_not_in_use_counts_in_nothing(tmp_path):
    root = _app(tmp_path / "shop")
    before = assess(root)
    assert {c.name for c in before.components} == {"Web", "Old", "Win"}
    with dp.leaving_out({"Win/Win.csproj", "Old/Old.csproj"}):
        a = assess(root)
    assert [c.name for c in a.components] == ["Web"] and {"Win/Win.csproj", "Old/Old.csproj"} <= {c.project.rel for c in a.tests}
    assert "desktop clients" in before.summary() and "desktop clients" not in a.summary()
    assert a.rating == "A" and a.score > before.score
    assert len(assess(root).components) == 3                     # only within the block


def test_parts_json():
    p = {"apps/a": ["x.csproj", "*"], ".": ["w.csproj"], "e": []}
    assert dp.parse(dp.dump(p)) == {"apps/a": ["*", "x.csproj"], ".": ["w.csproj"]}
    assert dp.dump({}) is None and dp.parse("nope") == dp.parse("[]") == dp.parse(None) == {}
    assert dp.folder_off(p, "apps/a") and not dp.folder_off({".": ["*"]}, "")
    assert dp.components_of(p, "apps/a/") == {"x.csproj"} and dp.components_of(p, None) == {"w.csproj"}


def test_section_escapes_and_checks():
    h = _parts_section({"apps/<x>": {"off": True, "components": {"a'b.csproj": {"name": "A", "role": "web", "off": False}}}}, True)
    assert "<x>" not in h and "a'b" not in h and h.count(" checked") == 1
    assert _parts_section({".": {"off": False, "components": {}}}, False) == ""
