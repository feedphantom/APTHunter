"""app.py stays a thin shell; views live in apt_hunter/ui/*.py."""

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class UiModulesTests(unittest.TestCase):
    def test_app_py_is_a_thin_shell(self):
        lines = (ROOT / "app.py").read_text(encoding="utf-8").splitlines()
        self.assertLess(len(lines), 400)

    def test_every_view_has_a_render_function(self):
        from apt_hunter.ui import analysis, catalog, groups, intel

        for module, names in (
            (groups, ["render_techniques_reverse", "render_groups", "render_activity"]),
            (analysis, ["render_compare", "render_navigator", "render_relations"]),
            (catalog, ["render_attack", "render_campaigns", "render_software"]),
            (
                intel,
                [
                    "render_vulnerabilities",
                    "render_malpedia",
                    "render_own_data",
                    "render_changes",
                    "render_sources",
                    "render_statistics",
                    "render_world_map",
                ],
            ),
        ):
            for name in names:
                self.assertTrue(callable(getattr(module, name)), f"{module.__name__}.{name}")

    def test_dispatch_covers_all_sidebar_views(self):
        tree = ast.parse((ROOT / "app.py").read_text(encoding="utf-8"))
        views = dispatch = None
        for node in tree.body:
            if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "_VIEWS":
                views = [elt.value for elt in node.value.elts]
            if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "_VIEWS_RENDER":
                dispatch = [key.value for key in node.value.keys]
        self.assertIsNotNone(views)
        self.assertIsNotNone(dispatch)
        # Malware/Tools dispatch through render_software, not the table.
        self.assertEqual(set(views) - {"🦠 Malware", "🧰 Herramientas"}, set(dispatch))


if __name__ == "__main__":
    unittest.main()
