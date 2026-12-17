import json
import unittest
from unittest.mock import patch

from util_1c_rac import inventory

CLUSTER = "11111111-1111-1111-1111-111111111111"
UID = "22222222-2222-2222-2222-222222222222"
NAME = "CUJ123_BP"
HOST = f"cluster : {CLUSTER}\nhost : local"
ROW = f"infobase : {UID}\nname : {NAME}"
INFO = ROW + f"\ndb-server : LOCAL\ndb-name : {NAME}\nscheduled-jobs-deny : on"
FREE = {"instance": "local", "database_id": None, "created": None, "sql_sessions": 0}
DB = dict(FREE, database_id=7, created="2026-01-01 10:11:12.000")


class InventoryTest(unittest.TestCase):
    def check_pair(self, row=ROW, db=DB, info=INFO, sessions="", host=HOST):
        with patch.object(
            inventory, "run", side_effect=[host, row, json.dumps(db), info, sessions]
        ):
            return inventory.inspect("rac", CLUSTER, NAME)

    def test_absence(self):
        self.assertIsNone(self.check_pair(ROW.replace(NAME, "other"), FREE)["infobase"])

    def test_identity(self):
        result = self.check_pair()
        self.assertEqual(
            (result["infobase"], result["database_id"], result["created"]),
            (UID, 7, DB["created"]),
        )

    def test_incomplete_or_ambiguous(self):
        for row, db in [
            (ROW, FREE),
            (ROW.replace(NAME, "other"), DB),
            (ROW + "\n\n" + ROW, DB),
            ("", FREE),
            ("error", FREE),
        ]:
            with self.subTest(row=row), self.assertRaises((ValueError, KeyError)):
                self.check_pair(row, db)

    def test_binding_and_policy(self):
        for old, new in [
            (UID, CLUSTER),
            ("LOCAL", "remote"),
            ("db-name : " + NAME, "db-name : other"),
            ("on", "off"),
        ]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                self.check_pair(info=INFO.replace(old, new))

    def test_invalid_target(self):
        with patch.object(inventory, "run") as run:
            for name in ("shared_dev", "CUJ123_a'", "CUJ123_a;"):
                with self.assertRaises(ValueError):
                    inventory.inspect("rac", CLUSTER, name)
            run.assert_not_called()

    def test_exit_codes(self):
        idle = self.check_pair()
        for result, mode, code in [
            (idle, "idle", 0),
            (idle, "absent", 1),
            (self.check_pair(sessions=f"session : {UID}"), "idle", 1),
            (self.check_pair(db=dict(DB, sql_sessions=1)), "idle", 1),
        ]:
            with (
                patch.object(inventory, "inspect", return_value=result),
                patch(
                    "sys.argv",
                    [
                        "inventory",
                        "--rac",
                        "rac",
                        "--cluster",
                        CLUSTER,
                        "--name",
                        NAME,
                        "--expect",
                        mode,
                    ],
                ),
                patch("builtins.print"),
            ):
                self.assertEqual(inventory.main(), code)
