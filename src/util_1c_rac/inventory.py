"""Read-only preflight and identity check for a local disposable SQL/RAC pair."""

import argparse
import json
import re
import subprocess
import sys
from uuid import UUID


def run(*args):
    return subprocess.run(
        args, check=True, capture_output=True, timeout=30
    ).stdout.decode("utf-8-sig")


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


def inspect(rac, cluster, name):
    if not re.fullmatch(r"CUJ[1-9][0-9]{0,9}_[a-zA-Z0-9_]{1,48}", name):
        raise ValueError("Expected CUJ<number>_<suffix>")
    scope = f"--cluster={UUID(cluster)}"
    clusters = parse(run(rac, "cluster", "list"), "cluster")
    (host,) = [c["host"] for c in clusters if UUID(c["cluster"]) == UUID(cluster)]
    rows = parse(run(rac, "infobase", "summary", "list", scope), "infobase")
    matches = [r for r in rows if r["name"].casefold() == name.casefold()]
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
    result.update(name=name, cluster=cluster, infobase=None, sessions=0)
    if not matches and result["database_id"] is None and result["created"] is None:
        return result
    if not result["database_id"] or not result["created"]:
        raise ValueError("Missing SQL database")
    (match,) = matches
    uid = str(UUID(match["infobase"]))
    target = f"--infobase={uid}"
    (info,) = parse(run(rac, "infobase", "info", scope, target), "infobase")
    if (
        info["infobase"] != uid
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
    parser.add_argument("--expect", choices=["absent", "idle"], required=True)
    args = parser.parse_args()
    try:
        result = inspect(args.rac, args.cluster, args.name)
        print(json.dumps(result, sort_keys=True))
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
