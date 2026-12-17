import json
import unittest
from unittest.mock import patch

from util_1c_rac import inventory

CLUSTER = "11111111-1111-1111-1111-111111111111"
UID = "22222222-2222-2222-2222-222222222222"
NAME = "CUJ123_BP"
HOST = f"cluster : {CLUSTER}\nhost : local"
ROW = f"infobase : {UID}\nname : {NAME}"
INFO = (
    ROW
    + f"\ndbms : MSSQLServer\ndb-server : LOCAL\ndb-name : {NAME}\nscheduled-jobs-deny : on"
)
OTHER = "33333333-3333-3333-3333-333333333333"
ALIAS = ROW.replace(UID, OTHER).replace(NAME, "alias")
LINK = INFO.replace(ROW, ALIAS)
FREE = {"instance": "local", "database_id": None, "created": None, "sql_sessions": 0}
DB = dict(FREE, database_id=7, created="2026-01-01 10:11:12.000")


class InventoryTest(unittest.TestCase):
    def check_pair(self, row=ROW, db=DB, info=INFO, sessions="", host=HOST, **kwargs):
        with patch.object(
            inventory,
            "run",
            side_effect=[host, row, json.dumps(db), info, row, info, sessions],
        ):
            return inventory.inspect("rac", CLUSTER, NAME, **kwargs)

    def test_rac_encoding(self):
        text = "descr : Проверка"
        for encoding in ("utf-8-sig", "cp866"):
            with patch.object(inventory.subprocess, "run") as command:
                command.return_value.stdout = text.encode(encoding)
                self.assertEqual(inventory.run("rac", "infobase", "info"), text)

    def setUp(self):
        mock = patch.object(inventory.subprocess, "run")
        self.sql = mock.start()
        self.addCleanup(mock.stop)
        self.sql.return_value.stdout = b"0\r\n"

    def test_changed_inventory(self):
        other = LINK.replace(NAME, "other")
        for rows, details in [
            (ALIAS, [other.replace("other", "stale")]),
            (ALIAS, [LINK]),
            (ALIAS, [other.replace("LOCAL", "remote")]),
            (ALIAS + "\n\n" + ROW, [other, INFO]),
            (ALIAS + "\n\n" + ALIAS, [other]),
        ]:
            with (
                self.subTest(rows=rows, details=details),
                patch.object(
                    inventory,
                    "run",
                    side_effect=[HOST, ALIAS, json.dumps(FREE), other, rows, *details],
                ),
                self.assertRaises(ValueError),
            ):
                inventory.inspect("rac", CLUSTER, NAME)

    def test_sql_collation(self):
        for output in (b"1", b"", b"error"):
            self.sql.return_value.stdout = output
            with self.assertRaises(ValueError):
                self.check_pair(ALIAS, FREE, LINK.replace(NAME, "private'$(x)"))
            self.assertNotIn("private", str(self.sql.call_args))

    def test_cleanup(self):
        owner = (UID, "7", DB["created"])
        other = LINK.replace(NAME, "other")
        self.assertEqual(self.check_pair(owner=owner)["infobase"], UID)
        result = self.check_pair(ALIAS, DB, other, owner=owner, detached=True)
        self.assertIsNone(result["infobase"])
        for identity in [
            None,
            (OTHER, "7", DB["created"]),
            (UID, "8", DB["created"]),
            (UID, "7", "old"),
        ]:
            with self.assertRaises(ValueError):
                self.check_pair(ALIAS, DB, other, owner=identity, detached=True)
        with self.assertRaises(ValueError):
            self.check_pair(owner=owner, detached=True)
        with self.assertRaises(ValueError):
            self.check_pair(ALIAS, DB, LINK, owner=owner, detached=True)
        with self.assertRaises(ValueError):
            self.check_pair(owner=(OTHER, "7", DB["created"]))

    def test_absence(self):
        self.assertIsNone(
            self.check_pair(ALIAS, FREE, LINK.replace(NAME, "other"))["infobase"]
        )

    def test_unavailable_details(self):
        denied = inventory.subprocess.CalledProcessError(1, "rac", stderr=b"private")
        args = [
            "inventory",
            "--rac",
            "rac",
            "--cluster",
            CLUSTER,
            "--name",
            NAME,
            "--expect",
            "absent",
        ]
        with (
            patch.object(
                inventory, "run", side_effect=[HOST, ALIAS, json.dumps(FREE), denied]
            ),
            patch("sys.argv", args),
            patch("builtins.print") as output,
        ):
            self.assertEqual(inventory.main(), 2)
            self.assertIn("infobase info", str(output.call_args_list))
            self.assertNotIn("private", str(output.call_args_list))

    def test_dbms(self):
        for value in ("", "dbms : PostgreSQL", "dbms : "):
            with self.subTest(value=value), self.assertRaises((ValueError, KeyError)):
                self.check_pair(info=INFO.replace("dbms : MSSQLServer", value))

    def test_reverse_bindings(self):
        for mode, rows, db, details in [
            ("absent", ALIAS, FREE, []),
            ("idle", ROW + "\n\n" + ALIAS, DB, [INFO]),
        ]:
            for link in [
                LINK,
                LINK.replace(NAME, NAME.lower()).replace("LOCAL", "sql-alias"),
                LINK.replace(NAME, ""),
                LINK.replace(NAME, "other").replace("LOCAL", ""),
                LINK.replace(NAME, "other").replace("MSSQLServer", ""),
                LINK.replace(NAME, "other").replace(OTHER, UID),
                LINK.replace(NAME, "other").replace("alias", "changed"),
            ]:
                replies = [
                    HOST,
                    rows,
                    json.dumps(db),
                    *details,
                    link,
                    f"session : {OTHER}",
                ]
                args = [
                    "inventory",
                    "--rac",
                    "rac",
                    "--cluster",
                    CLUSTER,
                    "--name",
                    NAME,
                    "--expect",
                    mode,
                ]
                with (
                    self.subTest(mode=mode, link=link),
                    patch.object(inventory, "run", side_effect=replies) as run,
                    patch("sys.argv", args),
                    patch("builtins.print"),
                ):
                    self.assertEqual(inventory.main(), 2)
                    self.assertEqual(run.call_args.args[-1], f"--infobase={OTHER}")
                    self.assertEqual(run.call_args.args[1:3], ("infobase", "info"))

    def test_idle_with_unrelated_registration(self):
        replies = [
            HOST,
            ALIAS + "\n\n" + ROW,
            json.dumps(DB),
            LINK.replace(NAME, "other"),
            INFO,
            ALIAS + "\n\n" + ROW,
            LINK.replace(NAME, "other"),
            INFO,
            "",
        ]
        with patch.object(inventory, "run", side_effect=replies):
            self.assertEqual(inventory.inspect("rac", CLUSTER, NAME)["infobase"], UID)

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
            (dict(idle, infobase=None), "detached", 0),
            (dict(idle, infobase=None, sql_sessions=1), "detached", 1),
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
