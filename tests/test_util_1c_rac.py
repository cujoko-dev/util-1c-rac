import unittest
from unittest.mock import patch

from util_1c_rac import Cluster, base
from util_1c_rac.rac import InfobaseNotFound


class ClusterTests(unittest.TestCase):
    def setUp(self):
        self.cluster = Cluster.__new__(Cluster)
        self.cluster.infobases = [{"demo": ""}, {"demo": "id1"}, {"demo": "id2"}]

    def test_first_nonempty_id(self):
        self.assertTrue(self.cluster.infobase_exists("demo"))
        self.assertEqual(self.cluster._get_infobase_id("demo"), "id1")

    def test_missing_infobase(self):
        self.assertFalse(self.cluster.infobase_exists("missing"))
        with self.assertRaises(InfobaseNotFound):
            self.cluster._get_infobase_id("missing")

    def test_invalid_response_is_not_a_missing_infobase(self):
        self.cluster.infobases = None
        with self.assertRaises(TypeError):
            self.cluster.infobase_exists("demo")

    def test_command_error_keeps_diagnostics(self):
        with patch.object(base.sub, "Popen") as process:
            process.return_value.communicate.return_value = (b"", b"denied")
            with self.assertRaisesRegex(ChildProcessError, "denied when listing"):
                base.run_command("rac", "listing")
