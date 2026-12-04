from pathlib import Path
from agno.tools.duckdb import DuckDbTools

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "ThreatLens_Sample_Dataset"

AUTH_PATH = (DATA_DIR / "auth.txt").as_posix()
DB_PATH = (BASE_DIR / "tmp" / "threatlens.duckdb").as_posix()

# Create database folder
(BASE_DIR / "tmp").mkdir(exist_ok=True)

# AUTH file columns
columns = """
    time BIGINT,
    source_user VARCHAR,
    destination_user VARCHAR,
    source_computer VARCHAR,
    destination_computer VARCHAR,
    authentication_type VARCHAR,
    logon_type VARCHAR,
    authentication_orientation VARCHAR,
    success_failure VARCHAR
"""

# Initialize Agno's built-in DuckDB toolkit
duckdb_tools = DuckDbTools(
    db_path=DB_PATH,
    init_commands=[
        f"""
        CREATE TABLE IF NOT EXISTS auth AS
        SELECT *
        FROM read_csv(
            '{AUTH_PATH}',
            header = false,
            columns = {{
                'time': 'BIGINT',
                'source_user': 'VARCHAR',
                'destination_user': 'VARCHAR',
                'source_computer': 'VARCHAR',
                'destination_computer': 'VARCHAR',
                'authentication_type': 'VARCHAR',
                'logon_type': 'VARCHAR',
                'authentication_orientation': 'VARCHAR',
                'success_failure': 'VARCHAR'
            }}
        )
        """
    ]
)

print("Agno DuckDB toolkit initialized successfully!")
print("AUTH table created successfully!")
print(f"Database location: {DB_PATH}")

# Show available Agno toolkit functions
print("\nAvailable DuckDbTools functions:")

for name in duckdb_tools.functions:
    print("-", name)

# Test 1: Show database tables
print("\n===== DATABASE TABLES =====")
print(duckdb_tools.show_tables(True))

# Test 2: Describe AUTH table
print("\n===== AUTH TABLE STRUCTURE =====")
print(duckdb_tools.describe_table("auth"))

# Test 3: Count AUTH records
print("\n===== AUTH RECORD COUNT =====")
print(
    duckdb_tools.run_query(
        "SELECT COUNT(*) AS total_records FROM auth"
    )
)

# Test 4: Filter a specific user
print("\n===== USER FILTER TEST =====")
print(
    duckdb_tools.run_query(
        """
        SELECT *
        FROM auth
        WHERE source_user = 'U111@DOM1'
        LIMIT 5
        """
    )
)

# Load remaining security log files using Agno DuckDbTools

print("\n===== LOADING REMAINING TABLES =====")

files = {
    "proc": DATA_DIR / "proc.txt",
    "flows": DATA_DIR / "flows.txt",
    "dns": DATA_DIR / "dns.txt",
    "redteam": DATA_DIR / "redteam.txt"
}

for table_name, file_path in files.items():

    query = f"""
    CREATE OR REPLACE TABLE {table_name} AS
    SELECT *
    FROM read_csv(
        '{file_path.as_posix()}',
        header = false,
        auto_detect = true
    )
    """

    result = duckdb_tools.run_query(query)

    print(f"\n{table_name.upper()} TABLE:")
    print(result)

print("\n===== FINAL TABLE VERIFICATION =====")
print(duckdb_tools.show_tables(True))

print("\n===== FINAL RECORD COUNTS =====")

print(duckdb_tools.run_query("""
    SELECT 'AUTH' AS table_name, COUNT(*) AS total_records FROM auth
    UNION ALL
    SELECT 'PROC', COUNT(*) FROM proc
    UNION ALL
    SELECT 'FLOWS', COUNT(*) FROM flows
    UNION ALL
    SELECT 'DNS', COUNT(*) FROM dns
    UNION ALL
    SELECT 'REDTEAM', COUNT(*) FROM redteam
"""))
