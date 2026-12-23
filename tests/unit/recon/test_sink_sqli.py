"""Tests for the SQL injection sink finder."""

import ast

from raksa_core.recon.sinks.sqli import find_sqli_sinks
from raksa_core.schemas import SinkInfo


def _sinks(source: str, file: str = "app.py") -> list[SinkInfo]:
    """Run the finder over one source file."""
    return find_sqli_sinks(file, ast.parse(source))


def _calls(sinks: list[SinkInfo]) -> list[str]:
    """Return the reported calls, in the order they were found."""
    return [sink.call for sink in sinks]


# --- the sinks ----------------------------------------------------------------


def test_an_f_string_query_is_a_sink() -> None:
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n'
    )
    assert len(sinks) == 1
    assert sinks[0].vuln_class == "sqli"
    assert sinks[0].call == "cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')"
    assert sinks[0].file == "app.py"
    assert sinks[0].line == 2
    assert sinks[0].handler == "handler"


def test_a_percent_formatted_query_is_a_sink() -> None:
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)\n'
    )
    assert _calls(sinks) == ["cursor.execute('SELECT * FROM users WHERE id = %s' % user_id)"]


def test_a_formatted_query_is_a_sink() -> None:
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    cursor.execute("SELECT * FROM users WHERE id = {}".format(user_id))\n'
    )
    assert _calls(sinks) == ["cursor.execute('SELECT * FROM users WHERE id = {}'.format(user_id))"]


def test_a_concatenated_query_is_a_sink() -> None:
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    cursor.execute("SELECT * FROM users WHERE id = " + user_id)\n'
    )
    assert _calls(sinks) == ["cursor.execute('SELECT * FROM users WHERE id = ' + user_id)"]


def test_a_query_built_two_lines_earlier_is_a_sink() -> None:
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        "    cursor.execute(query)\n"
    )
    assert _calls(sinks) == ["cursor.execute(query)"]
    assert sinks[0].line == 3


def test_a_sqlalchemy_text_call_is_a_sink() -> None:
    sinks = _sinks(
        "from sqlalchemy import text\n\n"
        "def handler(session, user_id):\n"
        '    session.execute(text(f"SELECT * FROM users WHERE id = {user_id}"))\n'
    )
    assert _calls(sinks) == ["text(f'SELECT * FROM users WHERE id = {user_id}')"]
    assert sinks[0].line == 4


def test_every_database_method_is_a_sink() -> None:
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    cursor.executemany(f"INSERT INTO users VALUES ({user_id})")\n'
        '    cursor.executescript(f"DELETE FROM users WHERE id = {user_id}")\n'
    )
    assert _calls(sinks) == [
        "cursor.executemany(f'INSERT INTO users VALUES ({user_id})')",
        "cursor.executescript(f'DELETE FROM users WHERE id = {user_id}')",
    ]
    assert [sink.line for sink in sinks] == [2, 3]


def test_a_query_of_an_outer_function_is_followed() -> None:
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        "\n"
        "    def inner():\n"
        "        cursor.execute(query)\n"
        "\n"
        "    inner()\n"
    )
    assert _calls(sinks) == ["cursor.execute(query)"]
    assert sinks[0].line == 5


def test_a_walrus_assignment_is_followed() -> None:
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    if (query := f"SELECT * FROM users WHERE id = {user_id}"):\n'
        "        cursor.execute(query)\n"
    )
    assert _calls(sinks) == ["cursor.execute(query)"]
    assert sinks[0].line == 3


def test_a_query_unpacked_from_a_tuple_is_followed() -> None:
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    query, other = f"SELECT * FROM users WHERE id = {user_id}", 1\n'
        "    cursor.execute(query)\n"
    )
    assert _calls(sinks) == ["cursor.execute(query)"]
    assert sinks[0].line == 3


def test_a_query_grown_by_an_addition_is_followed() -> None:
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    query = "SELECT * FROM users"\n'
        '    query += f" WHERE id = {user_id}"\n'
        "    cursor.execute(query)\n"
    )
    assert _calls(sinks) == ["cursor.execute(query)"]
    assert sinks[0].line == 4


def test_a_query_grown_by_two_constant_additions_is_followed() -> None:
    """A query that was built once stays a query, however many pieces follow."""
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        '    query += " AND active = 1"\n'
        '    query += " ORDER BY id"\n'
        "    cursor.execute(query)\n"
    )
    assert _calls(sinks) == ["cursor.execute(query)"]
    assert sinks[0].line == 5


def test_a_query_grown_by_a_long_chain_of_additions_is_followed() -> None:
    """A chain of additions of any length keeps the query that was built."""
    source = (
        'def handler(cursor, user_id):\n    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
    )
    source += "".join(f'    query += " AND c{index} = 1"\n' for index in range(20))
    source += "    cursor.execute(query)\n"
    sinks = _sinks(source)
    assert _calls(sinks) == ["cursor.execute(query)"]
    assert sinks[0].line == 23


def test_a_query_grown_by_a_substitution_is_followed() -> None:
    """A `%=` substitution puts a value into the query."""
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    query = "SELECT * FROM users WHERE id = %s"\n'
        "    query %= user_id\n"
        "    cursor.execute(query)\n"
    )
    assert _calls(sinks) == ["cursor.execute(query)"]
    assert sinks[0].line == 4


def test_a_query_grown_by_a_substitution_and_an_addition_is_followed() -> None:
    """A substitution keeps the query a query, whatever is added to it."""
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    query = "SELECT * FROM users WHERE id = %s"\n'
        "    query %= user_id\n"
        '    query += " ORDER BY id"\n'
        "    cursor.execute(query)\n"
    )
    assert _calls(sinks) == ["cursor.execute(query)"]
    assert sinks[0].line == 5


def test_a_substitution_of_a_constant_is_reported() -> None:
    """A `%` substitution written inline is reported, constant or not."""
    sinks = _sinks(
        'def handler(cursor):\n    cursor.execute("SELECT * FROM users WHERE id = %s" % "1")\n'
    )
    assert _calls(sinks) == ["cursor.execute('SELECT * FROM users WHERE id = %s' % '1')"]


# --- the forms that are not sinks ---------------------------------------------


def test_a_constant_query_with_bound_parameters_is_not_a_sink() -> None:
    """A bound parameter reaches the database as data, not as syntax."""
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))\n'
    )
    assert sinks == []


def test_a_constant_query_variable_is_not_a_sink() -> None:
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    query = "SELECT * FROM users WHERE id = ?"\n'
        "    cursor.execute(query, (user_id,))\n"
    )
    assert sinks == []


def test_a_constant_text_call_is_not_a_sink() -> None:
    sinks = _sinks(
        "from sqlalchemy import text\n\n"
        "def handler(session, user_id):\n"
        '    session.execute(text("SELECT * FROM users WHERE id = :id"), {"id": user_id})\n'
    )
    assert sinks == []


def test_a_constant_query_is_not_a_sink() -> None:
    sinks = _sinks("def handler(cursor):\n    cursor.execute('SELECT * FROM users')\n")
    assert sinks == []


def test_an_f_string_outside_a_database_call_is_not_a_sink() -> None:
    sinks = _sinks('def handler(logger, user_id):\n    logger.info(f"user {user_id} looked up")\n')
    assert sinks == []


def test_a_variable_of_another_function_is_not_followed() -> None:
    sinks = _sinks(
        "def other(user_id):\n"
        '    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        "    return query\n"
        "\n"
        "def handler(cursor):\n"
        "    cursor.execute(query)\n"
    )
    assert sinks == []


def test_a_query_grown_by_a_constant_addition_is_not_a_sink() -> None:
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    query = "SELECT * FROM users"\n'
        '    query += " WHERE id = ?"\n'
        "    cursor.execute(query, (user_id,))\n"
    )
    assert sinks == []


def test_a_query_that_reads_itself_is_not_a_sink() -> None:
    """A query that reads itself stays the constant query it was."""
    sinks = _sinks(
        "def handler(cursor):\n"
        '    query = "SELECT * FROM users"\n'
        '    query = query + " WHERE id = 1"\n'
        "    cursor.execute(query)\n"
    )
    assert sinks == []


def test_a_long_chain_of_constant_additions_is_not_a_sink() -> None:
    """A chain of constants is a constant query, however long the chain is."""
    source = 'def handler(cursor):\n    query = "SELECT * FROM users"\n'
    source += "".join(f'    query += " AND c{index} = 1"\n' for index in range(20))
    source += "    cursor.execute(query)\n"
    assert _sinks(source) == []


def test_a_long_chain_that_reads_itself_is_not_a_sink() -> None:
    """A query that reads itself over many lines stays the constant it was."""
    source = 'def handler(cursor):\n    query = "SELECT * FROM users"\n'
    source += "".join(f'    query = query + " AND c{index} = 1"\n' for index in range(8))
    source += "    cursor.execute(query)\n"
    assert _sinks(source) == []


def test_a_query_overwritten_after_a_substitution_is_not_a_sink() -> None:
    """A query that is written again after a substitution is the new query."""
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    query = "SELECT * FROM users WHERE id = %s"\n'
        "    query %= user_id\n"
        '    query = "SELECT * FROM users WHERE id = ?"\n'
        "    cursor.execute(query)\n"
    )
    assert sinks == []


def test_a_substitution_of_a_constant_is_not_a_sink() -> None:
    """A constant that is substituted into a constant keeps it a constant."""
    sinks = _sinks(
        "def handler(cursor):\n"
        '    query = "SELECT * FROM users WHERE id = %s"\n'
        '    query %= "1"\n'
        "    cursor.execute(query)\n"
    )
    assert sinks == []


def test_a_substitution_of_a_tuple_of_constants_is_not_a_sink() -> None:
    """A tuple of constants that is substituted keeps the query a constant."""
    sinks = _sinks(
        "def handler(cursor):\n"
        '    query = "SELECT * FROM users WHERE id = %s AND name = %s"\n'
        '    query %= ("1", "ada")\n'
        "    cursor.execute(query)\n"
    )
    assert sinks == []


def test_a_substitution_of_a_tuple_with_a_value_is_a_sink() -> None:
    """A tuple that carries a value builds the query it is substituted into."""
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    query = "SELECT * FROM users WHERE id = %s AND name = %s"\n'
        '    query %= (user_id, "ada")\n'
        "    cursor.execute(query)\n"
    )
    assert _calls(sinks) == ["cursor.execute(query)"]
    assert sinks[0].line == 4


def test_a_substitution_of_a_nested_tuple_of_constants_is_not_a_sink() -> None:
    """A tuple of tuples of constants still holds no value that changes."""
    sinks = _sinks(
        "def handler(cursor):\n"
        '    query = "SELECT * FROM users WHERE id = %s"\n'
        '    query %= (("1",),)\n'
        "    cursor.execute(query)\n"
    )
    assert sinks == []


def test_a_query_that_reads_itself_with_a_value_is_a_sink() -> None:
    sinks = _sinks(
        "def handler(cursor, user_id):\n"
        '    query = "SELECT * FROM users"\n'
        '    query = query + " WHERE id = " + user_id\n'
        "    cursor.execute(query)\n"
    )
    assert _calls(sinks) == ["cursor.execute(query)"]
    assert sinks[0].line == 4


def test_a_long_chain_that_reads_itself_is_a_sink_when_it_was_built() -> None:
    """A chain that reads itself keeps the query that was built at its start."""
    source = (
        'def handler(cursor, user_id):\n    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
    )
    source += "".join(f'    query = query + " AND c{index} = 1"\n' for index in range(8))
    source += "    cursor.execute(query)\n"
    sinks = _sinks(source)
    assert _calls(sinks) == ["cursor.execute(query)"]
    assert sinks[0].line == 11
