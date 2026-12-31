import json
import pathlib
import subprocess
import tempfile
import unittest
BIN = pathlib.Path(__file__).resolve().parents[1] / "fim"
class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)/"root"
        self.root.mkdir()
        self.base=self.root.parent/"baseline"
    def run_fim(self, cmd, expected):
        p=subprocess.run([str(BIN),cmd,str(self.root),str(self.base),"lab"],capture_output=True,text=True)
        self.assertEqual(p.returncode,expected,p.stderr)
        return [json.loads(x) for x in p.stdout.splitlines()]
    def test_clean_and_changes(self):
        (self.root/"changed").write_text("old")
        (self.root/"deleted").write_text("delete")
        self.run_fim("baseline",0)
        self.assertEqual(self.run_fim("check",0),[])
        (self.root/"changed").write_text("new")
        (self.root/"deleted").unlink()
        (self.root/"new").write_text("add")
        events=self.run_fim("check",1)
        self.assertEqual({e["type"]:e["path"] for e in events},
                         {"file_modified":"changed","file_deleted":"deleted","file_added":"new"})
        self.assertTrue(all(e["source"]=="lab" for e in events))
    def test_symlink_and_special_paths(self):
        (self.root/"link").symlink_to("/etc/passwd")
        (self.root/"line\nname").write_text("data")
        self.run_fim("baseline",0)
        (self.root/"line\nname").write_text("new")
        events=self.run_fim("check",1)
        self.assertEqual(events[0]["path"],"line\nname")
        self.assertEqual(len(events),1)
    def test_invalid_baseline(self):
        self.base.write_text("invalid\n")
        self.run_fim("check",2)
    def test_baseline_inside_root_rejected(self):
        self.base=self.root/"baseline"
        self.run_fim("baseline",2)
if __name__=="__main__":
    unittest.main()
