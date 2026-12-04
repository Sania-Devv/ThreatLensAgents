
from pathlib import Path
from agno.tools.duckdb import DuckDbTools

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "tmp" / "threatlens.duckdb"

duckdb_tools = DuckDbTools(db_path=DB_PATH.as_posix())

query = """
WITH proc_evidence AS (
    SELECT
        a.time AS login_time,
        a.source_user,
        a.source_computer,
        a.destination_computer,

        TO_JSON(
            LIST(
                CONCAT(
                    p.column4,
                    ' [',
                    p.column5,
                    '] at ',
                    CAST(p.column0 AS VARCHAR)
                )
            )
        ) AS processes

    FROM auth a
    JOIN proc p
        ON p.column1 = a.source_user
        AND p.column2 = a.source_computer
        AND p.column0 BETWEEN a.time + 1 AND a.time + 2

    WHERE a.success_failure = 'Success'
    GROUP BY 1, 2, 3, 4
),

flow_evidence AS (
    SELECT
        a.time AS login_time,
        a.source_user,
        a.source_computer,
        a.destination_computer,

        TO_JSON(
            LIST(
                CONCAT(
                    'Port ',
                    CAST(f.column5 AS VARCHAR),
                    ' / ',
                    f.column6,
                    ' at ',
                    CAST(f.column0 AS VARCHAR)
                )
            )
        ) AS network_activity

    FROM auth a
    JOIN flows f
        ON f.column2 = a.source_computer
        AND f.column4 = a.destination_computer
        AND f.column0 BETWEEN a.time + 2 AND a.time + 3

    WHERE a.success_failure = 'Success'
    GROUP BY 1, 2, 3, 4
),

dns_evidence AS (
    SELECT
        a.time AS login_time,
        a.source_user,
        a.source_computer,
        a.destination_computer,

        TO_JSON(
            LIST(
                CONCAT(
                    'DNS event at ',
                    CAST(d.column0 AS VARCHAR)
                )
            )
        ) AS dns_activity

    FROM auth a
    JOIN dns d
        ON d.column1 = a.source_computer
        AND d.column2 = a.destination_computer
        AND d.column0 = a.time + 1

    WHERE a.success_failure = 'Success'
    GROUP BY 1, 2, 3, 4
)

SELECT
    a.time AS login_time,
    a.source_user AS user,
    a.source_computer,
    a.destination_computer,

    p.processes,
    f.network_activity,
    d.dns_activity,

    CASE
        WHEN r.column0 IS NOT NULL THEN 'YES'
        ELSE 'NO'
    END AS redteam_reference_match

FROM auth a

LEFT JOIN proc_evidence p
    ON p.login_time = a.time
    AND p.source_user = a.source_user
    AND p.source_computer = a.source_computer
    AND p.destination_computer = a.destination_computer

LEFT JOIN flow_evidence f
    ON f.login_time = a.time
    AND f.source_user = a.source_user
    AND f.source_computer = a.source_computer
    AND f.destination_computer = a.destination_computer

LEFT JOIN dns_evidence d
    ON d.login_time = a.time
    AND d.source_user = a.source_user
    AND d.source_computer = a.source_computer
    AND d.destination_computer = a.destination_computer

LEFT JOIN redteam r
    ON r.column0 = a.time
    AND r.column1 = a.source_user
    AND r.column2 = a.source_computer
    AND r.column3 = a.destination_computer

WHERE a.success_failure = 'Success'
ORDER BY a.time
LIMIT 10
"""

print("\n===== COMBINED MULTI-SOURCE INVESTIGATION =====")
result = duckdb_tools.run_query(query)
print(result)
