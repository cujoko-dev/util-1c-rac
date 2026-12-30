"""Read-only preflight and identity check for a local disposable SQL/RAC pair."""

import argparse
import json
import re
import subprocess
import sys
from uuid import UUID

from .base import _decode_rac_output


def run(*args):
    data = subprocess.run(args, check=True, capture_output=True, timeout=30).stdout
    if args[0] == "sqlcmd":
        return data.decode("utf-8-sig")
    return _decode_rac_output(data).removeprefix("\ufeff")


def parse(text, key):
    rows = []
    for block in re.split(r"\r?\n\s*\r?\n", text.strip()):
        row = {}
        for line in block.splitlines():
            field, sep, value = line.partition(":")
            if not sep or not field.strip() or field.strip() in row:
                raise ValueError("Malformed RAC output")
            row[field.strip()] = value.strip()
        UUID(row[key])
        rows.append(row)
    return rows


def check_sql_names(name, others):
    """Use master collation locally. Keep RAC values off the command line."""
    if not others:
        return
    # Binary literals avoid SQL and sqlcmd interpolation of registration data.
    values = []
    for other in others:
        data = other.encode("utf-16-le")
        if len(data) > 256 or "\0" in other:
            raise ValueError("Invalid database name")
        values.append(f"(CONVERT(nvarchar(128),0x{data.hex()}))")
    query = f"""SET NOCOUNT ON;
    SELECT COUNT(*) FROM (VALUES {",".join(values)}) AS bindings(dbname)
    WHERE dbname = CONVERT(nvarchar(128),0x{name.encode("utf-16-le").hex()});
    GO
    """
    output = subprocess.run(
        ["sqlcmd", "-S", "lpc:.", "-E", "-C", "-b", "-d", "master", "-h", "-1", "-x"],
        input=query.encode("ascii"),
        capture_output=True,
        check=True,
        timeout=30,
    ).stdout
    if output.strip() != b"0":
        raise ValueError("Cannot exclude a second SQL binding")


def bindings(rac, scope, rows, name):
    snapshot = {}
    seen = set()
    for row in rows:
        uid = str(UUID(row["infobase"]))
        if uid in seen or not row["name"]:
            raise ValueError("Invalid registration summary")
        seen.add(uid)
        try:
            details = run(rac, "infobase", "info", scope, f"--infobase={uid}")
        except subprocess.CalledProcessError:
            print(
                "RAC infobase info failed. Check access to all registrations.",
                file=sys.stderr,
            )
            raise
        (info,) = parse(details, "infobase")
        if (
            info["infobase"] != uid
            or info["name"] != row["name"]
            or not info["dbms"]
            or not info["db-server"]
            or not info["db-name"]
        ):
            raise ValueError("Incomplete or inconsistent registration")
        snapshot[uid] = {
            key: info[key] for key in ("name", "dbms", "db-server", "db-name")
        }
        if row["name"].casefold() == name.casefold():
            snapshot[uid]["scheduled-jobs-deny"] = info["scheduled-jobs-deny"]
        elif info["db-name"].casefold() == name.casefold():
            # A different server spelling may still resolve to the same instance.
            raise ValueError("Possible second SQL binding")

    return snapshot


def inspect(rac, cluster, name, *, owner=None, detached=False):
    if not re.fullmatch(r"CUJ[1-9][0-9]{0,9}_[a-zA-Z0-9_]{1,48}", name):
        raise ValueError("Expected CUJ<number>_<suffix>")
    scope = f"--cluster={UUID(cluster)}"
    clusters = parse(run(rac, "cluster", "list"), "cluster")
    (host,) = [c["host"] for c in clusters if UUID(c["cluster"]) == UUID(cluster)]
    rows = parse(run(rac, "infobase", "summary", "list", scope), "infobase")

    query = f"""
    SET NOCOUNT ON;
    IF ISNULL(HAS_PERMS_BY_NAME(NULL,NULL,'VIEW ANY DATABASE'),0) <> 1
       OR ISNULL(HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER PERFORMANCE STATE'),0) <> 1
       THROW 50000, 'Insufficient inventory permissions', 1;
    SELECT @@SERVERNAME AS instance, DB_ID('{name}') AS database_id,
        (SELECT CONVERT(varchar(23),create_date,121) FROM sys.databases
         WHERE name='{name}') AS created,
        (SELECT COUNT(*) FROM sys.dm_exec_sessions
         WHERE database_id=DB_ID('{name}')) AS sql_sessions
    FOR JSON PATH, INCLUDE_NULL_VALUES, WITHOUT_ARRAY_WRAPPER;
    """
    result = json.loads(
        run(
            "sqlcmd",
            "-S",
            "lpc:.",
            "-E",
            "-C",
            "-b",
            "-h",
            "-1",
            "-w",
            "4096",
            "-Q",
            query,
        )
    )
    if not host or result["instance"].casefold() != host.casefold():
        raise ValueError("Expected local SQL default instance on the cluster host")
    first = bindings(rac, scope, rows, name)
    again = parse(run(rac, "infobase", "summary", "list", scope), "infobase")
    if first != bindings(rac, scope, again, name):
        raise ValueError("Registration inventory changed")
    matches = [
        uid for uid, item in first.items() if item["name"].casefold() == name.casefold()
    ]
    check_sql_names(
        name, [item["db-name"] for uid, item in first.items() if uid not in matches]
    )
    if owner:
        previous, database_id, created = owner
        previous = str(UUID(previous))
        if (result["database_id"], result["created"]) != (int(database_id), created):
            raise ValueError("SQL identity mismatch")
        if detached:
            if matches or previous in first:
                raise ValueError("Registration still present")
        elif matches != [previous]:
            raise ValueError("Registration identity mismatch")
    elif detached:
        raise ValueError("Recorded identity required")
    result.update(name=name, cluster=cluster, infobase=None, sessions=0)
    if detached or (
        not matches and result["database_id"] is None and result["created"] is None
    ):
        return result
    if not result["database_id"] or not result["created"]:
        raise ValueError("Missing SQL database")
    (uid,) = matches
    info = first[uid]
    target = f"--infobase={uid}"

    if (
        info["dbms"].casefold() != "mssqlserver"
        or info["name"] != name
        or info["db-server"].casefold() != host.casefold()
        or info["db-name"] != name
        or info["scheduled-jobs-deny"] != "on"
    ):
        raise ValueError("Registration binding or job policy mismatch")
    sessions = run(rac, "session", "list", scope, target)
    result.update(
        infobase=uid,
        sessions=len(parse(sessions, "session")) if sessions.strip() else 0,
    )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rac", required=True)
    parser.add_argument("--cluster", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument(
        "--expect", choices=["absent", "idle", "detached"], required=True
    )
    parser.add_argument("--owner", nargs=3, metavar=("UUID", "DATABASE_ID", "CREATED"))
    args = parser.parse_args()
    if args.expect == "absent" and args.owner:
        parser.error("--owner requires idle or detached")
    try:
        result = inspect(
            args.rac,
            args.cluster,
            args.name,
            owner=args.owner,
            detached=args.expect == "detached",
        )
        print(json.dumps(result, sort_keys=True))
        if args.expect == "detached":
            return int(result["sql_sessions"] > 0)
        if args.expect == "absent":
            return int(result["infobase"] is not None)
        return int(
            not result["infobase"]
            or result["sessions"] > 0
            or result["sql_sessions"] > 0
        )
    except (
        OSError,
        subprocess.SubprocessError,
        KeyError,
        ValueError,
        TypeError,
        AttributeError,
    ) as exc:
        print(f"Inventory unavailable ({type(exc).__name__})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
