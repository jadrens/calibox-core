import json
import unittest
from unittest.mock import patch

import ci_plan as ci


class PlanTests(unittest.TestCase):
    def test_paths(self):
        self.assertEqual(ci.select(["docs/a.md", "client-dashboard/b.ts"]), {"docs", "dashboard"})
        self.assertEqual(ci.select(["server-panel/src/a.rs", "server-panel/Cargo.lock"]), {"server-panel"})
        self.assertEqual(ci.select(["docs/site/public/examples/a.yaml"]), ci.RUST | {"docs"})
        for path in ["Cargo.lock", "crates/a/Cargo.toml", "tools/build", ".github/workflows/ci.yml"]:
            self.assertEqual(ci.select([path]), ci.ALL)

    def test_transitive(self):
        def package(name, *deps):
            return dict(name="calibox-" + name, manifest_path=f"/repo/crates/{name}/Cargo.toml",
                        dependencies=[dict(name="calibox-" + d) for d in deps])

        metadata = dict(workspace_root="/repo", packages=[
            package("x"), package("adtp", "x"), package("core", "adtp"), package("hy2")])
        jobs = ci.affected({"crates/x"}, metadata)
        self.assertEqual(jobs, ci.RUST - {"dirtls", "hy2"})
        self.assertEqual({m["name"] for m in ci.matrix(jobs)}, {"crates", "adtp", "core"})
        self.assertEqual(list(ci.matrix({"docs"})), [])

    def test_merge(self):
        def dev():
            return ci.plan("push", "refs/heads/dev", "owner/repo", "base")

        with patch.object(ci, "run", side_effect=["base tip", "new", "old"]):
            self.assertEqual(dev(), ci.ALL)
        with patch.object(ci, "run", side_effect=["base tip", "same", "same", "Cargo.lock"]):
            self.assertEqual(dev(), ci.ALL)
        push = dict(conclusion="success", head_sha="tip", head_repository={"full_name": "owner/repo"}, id=1)
        jobs = [dict(name="test (core)", conclusion="success"), dict(name="windows", conclusion="skipped")]
        with patch.object(ci, "run", side_effect=[
            "base tip", "same", "same", "", json.dumps(dict(workflow_runs=[push])), json.dumps(dict(jobs=jobs))
        ]):
            self.assertEqual(dev(), ci.ALL - {"core"})

    def test_forced(self):
        self.assertEqual(ci.plan("workflow_dispatch", "refs/heads/dev", "", ""), ci.ALL)
        self.assertEqual(ci.plan("push", "refs/heads/main", "", ""), ci.ALL)


if __name__ == "__main__":
    unittest.main()
