
from pathlib import Path
from agno.tools.duckdb import DuckDbTools

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "tmp" / "threatlens.duckdb"

duckdb_tools = DuckDbTools(db_path=DB_PATH.as_posix())

tables = ["auth", "proc", "flows", "dns", "redteam"]

# Table structures
for table in tables:
    print(f"\n===== {table.upper()} TABLE STRUCTURE =====")
    print(duckdb_tools.describe_table(table))

# Sample records
print("\n===== SAMPLE RECORDS FROM ALL TABLES =====")

for table in tables:
    print(f"\n===== {table.upper()} SAMPLE DATA =====")
    print(duckdb_tools.run_query(
        f"SELECT * FROM {table} LIMIT 3"
    ))
