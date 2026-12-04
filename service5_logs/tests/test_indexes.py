def test_user_and_severity_queries_use_indexes(sandbox):
    service = sandbox.load("service5_logs")
    connection = service.get_db_connection()
    try:
        for field, value in (("user_id", 2), ("severity", "Critical")):
            plan = connection.execute(
                f"EXPLAIN QUERY PLAN SELECT * FROM logs WHERE {field} = ? ORDER BY log_id",
                (value,),
            ).fetchone()[-1]
            assert f"logs_{field}_idx" in plan
    finally:
        connection.close()
