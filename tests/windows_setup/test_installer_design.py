"""Portable XAML structure tests. Windows rendering remains a native check."""
from pathlib import Path
import re
import unittest
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[2] / "deploy/windows-winui"
X = "{http://schemas.microsoft.com/winfx/2006/xaml}"
APPS = ("Tracebolt.Installer", "Tracebolt.Setup")


def view(app):
    root = ET.parse(ROOT / app / "MainWindow.xaml").getroot()
    return root, {e.get(X + "Name"): e for e in root.iter() if X + "Name" in e.attrib}


class InstallerDesign(unittest.TestCase):
    def test_header_and_actions_never_share_the_same_grid_cell(self):
        for app in APPS:
            with self.subTest(app=app):
                root, controls = view(app)
                content = controls["StepScroll"]
                rail = controls["Rail"]
                self.assertEqual((content.get("Grid.Row"), content.get("Grid.Column")), ("1", "1"))
                self.assertEqual((rail.get("Grid.Row", "0"), rail.get("Grid.Column")), ("0", "1"))
                setters = {s.get("Target"): s.get("Value") for s in controls["Wide"].findall(".//{*}Setter")}
                self.assertEqual((setters["Rail.(Grid.Row)"], setters["Rail.(Grid.Column)"]), ("1", "0"))
                self.assertEqual(content.get("VerticalScrollBarVisibility"), "Auto")
                self.assertEqual(controls["ConnectionArt"].get("Visibility"), "Collapsed")
                self.assertEqual(setters["ConnectionArt.Visibility"], "Visible")
                self.assertEqual(controls["StepText"].get("AutomationProperties.LiveSetting"), "Polite")
                self.assertIn(controls["StageProgress"], list(rail.iter()))
                names = [e.get(X + "Name") for e in root.iter() if X + "Name" in e.attrib]
                self.assertEqual(len(names), len(set(names)))

    def test_shared_dashboard_mark_and_contrast_resources(self):
        mark = ET.parse(ROOT.parents[1] / "web/public/favicon.svg")
        paths = [path.get("d") for path in mark.findall(".//{*}path")]
        for app in APPS:
            with self.subTest(app=app):
                root, controls = view(app)
                self.assertEqual([p.get("Data") for p in controls["TopLine"].findall(".//{*}Path")], paths)
                themes = {d.get(X + "Key"): {e.get(X + "Key"): e.get("Color") for e in d}
                          for d in root.findall(".//{*}ResourceDictionary") if d.get(X + "Key")}
                self.assertEqual(set(themes), {"Light", "Default", "HighContrast"})
                self.assertEqual(themes["Light"].keys(), themes["Default"].keys())
                self.assertEqual(themes["Light"].keys(), themes["HighContrast"].keys())
                for color in themes["HighContrast"].values():
                    self.assertRegex(color, r"^\{ThemeResource SystemColor\w+Color\}$")

    def test_preview_stays_inert_and_live_consent_starts_unchecked(self):
        _, demo = view("Tracebolt.Setup")
        self.assertEqual(demo["ModeLabel"].get("Text"), "Design preview")
        self.assertEqual(demo["ReviewConsent"].get("IsChecked"), "False")
        self.assertEqual(demo["PreviewButton"].get("IsEnabled"), "False")
        self.assertNotIn("InstallButton", demo)
        root, controls = view("Tracebolt.Installer")
        self.assertEqual(controls["ModeLabel"].get("Text"), "Local review")
        self.assertEqual(controls["StageProgress"].get("Maximum"), "2")
        for name in ("ReviewButton", "InstallButton", "ConfirmRemovalButton"):
            self.assertEqual(controls[name].get("IsEnabled"), "False")
        checks = root.findall(".//{*}CheckBox")
        self.assertEqual(len(checks), 7)
        for check in checks:
            self.assertEqual(check.get("IsChecked", "False"), "False")
        for name in ("ManagerText", "EnrollmentOriginText", "AgentOriginText", "FingerprintsText"):
            self.assertEqual(controls[name].get("IsTextSelectionEnabled"), "True")

    def test_dev_bridge_distinguishes_elevation_unknown_token_and_core_denial(self):
        app = ROOT / "Tracebolt.Installer"
        bridge = (app / "SetupBridge.cs").read_text()
        window = (app / "MainWindow.xaml.cs").read_text()
        load = bridge.index("IntPtr module = LoadLibraryExW")
        self.assertIn("returned != sizeof(uint)", bridge[:load])
        self.assertIn("throw new SecurityException()", bridge[:load])
        self.assertIn("IsInRole(WindowsBuiltInRole.Administrator)", bridge[:load])
        self.assertIn("throw new ElevatedSetupException()", bridge[:load])
        self.assertIn("SetLastError = true", bridge)
        self.assertIn("throw new CoreAccessException()", bridge[load:])
        for name in ("ElevatedSetupException", "CoreAccessException"):
            self.assertLess(window.index(f"catch ({name})"), window.index("ex is SecurityException"))

    def test_declared_events_resolve_to_handlers_in_the_matching_app(self):
        for app in APPS:
            root, _ = view(app)
            code = (ROOT / app / "MainWindow.xaml.cs").read_text()
            for node in root.iter():
                for event in ("Click", "Checked", "Unchecked"):
                    if handler := node.get(event):
                        self.assertRegex(code, r"\b" + re.escape(handler) + r"\s*\(")
