"""Tests for the command injection sink finder."""

import ast

import pytest

from raksa_core.recon.sinks.cmdi import find_cmdi_sinks
from raksa_core.schemas import SinkInfo


def _sinks(source: str, file: str = "app.py") -> list[SinkInfo]:
    """Run the finder over one source file."""
    return find_cmdi_sinks(file, ast.parse(source))


def _calls(sinks: list[SinkInfo]) -> list[str]:
    """Return the reported calls, in the order they were found."""
    return [sink.call for sink in sinks]


# --- the sinks ----------------------------------------------------------------


def test_os_system_with_an_influenceable_command_is_a_sink() -> None:
    sinks = _sinks("import os\n\nos.system(user_input)\n")
    assert len(sinks) == 1
    assert sinks[0].vuln_class == "cmdi"
    assert sinks[0].call == "os.system(user_input)"
    assert sinks[0].file == "app.py"
    assert sinks[0].line == 3


def test_os_popen_with_an_influenceable_command_is_a_sink() -> None:
    sinks = _sinks("import os\n\nos.popen(user_input)\n")
    assert _calls(sinks) == ["os.popen(user_input)"]


@pytest.mark.parametrize(
    "call",
    [
        "subprocess.run(cmd, shell=True)",
        "subprocess.call(cmd, shell=True)",
        "subprocess.check_call(cmd, shell=True)",
        "subprocess.check_output(cmd, shell=True)",
        "subprocess.Popen(cmd, shell=True)",
    ],
)
def test_subprocess_with_a_shell_is_a_sink(call: str) -> None:
    sinks = _sinks(f"import subprocess\n\n{call}\n")
    assert _calls(sinks) == [call]


def test_asyncio_create_subprocess_shell_is_a_sink() -> None:
    sinks = _sinks("import asyncio\n\nasyncio.create_subprocess_shell(user_input)\n")
    assert _calls(sinks) == ["asyncio.create_subprocess_shell(user_input)"]


def test_eval_with_an_influenceable_argument_is_a_sink() -> None:
    sinks = _sinks("eval(user_input)\n")
    assert _calls(sinks) == ["eval(user_input)"]


def test_exec_with_an_influenceable_argument_is_a_sink() -> None:
    sinks = _sinks("exec(user_input)\n")
    assert _calls(sinks) == ["exec(user_input)"]


# --- the forms that are not sinks ---------------------------------------------


def test_an_argument_list_without_a_shell_is_not_a_sink() -> None:
    """A list that never reaches a shell cannot be broken with shell syntax."""
    sinks = _sinks("import subprocess\n\nsubprocess.run(['ls', user_input], check=True)\n")
    assert sinks == []


def test_subprocess_without_a_shell_is_not_a_sink() -> None:
    sinks = _sinks("import subprocess\n\nsubprocess.run(user_input)\n")
    assert sinks == []


def test_subprocess_with_shell_false_is_not_a_sink() -> None:
    sinks = _sinks("import subprocess\n\nsubprocess.run(user_input, shell=False)\n")
    assert sinks == []


def test_asyncio_create_subprocess_exec_is_not_a_sink() -> None:
    """Only the shell variant of the asyncio call reaches a shell."""
    sinks = _sinks("import asyncio\n\nasyncio.create_subprocess_exec(user_input)\n")
    assert sinks == []


def test_a_constant_command_is_not_a_sink() -> None:
    """A request cannot influence a constant, so there is nothing to exploit."""
    sinks = _sinks("import os\n\nos.system('ls -la')\n")
    assert sinks == []


def test_eval_with_a_constant_argument_is_not_a_sink() -> None:
    sinks = _sinks("eval('1 + 1')\n")
    assert sinks == []


def test_a_constant_concatenation_is_not_a_sink() -> None:
    sinks = _sinks("import os\n\nos.system('ls' + ' -la')\n")
    assert sinks == []


def test_a_method_named_system_on_another_object_is_not_a_sink() -> None:
    sinks = _sinks("runner.system(user_input)\n")
    assert sinks == []


# --- the arguments that carry influence ---------------------------------------


def test_an_fstring_command_is_a_sink() -> None:
    sinks = _sinks("import os\n\nos.system(f'ls {user_input}')\n")
    assert _calls(sinks) == ["os.system(f'ls {user_input}')"]


def test_a_concatenated_command_is_a_sink() -> None:
    sinks = _sinks("import os\n\nos.system('ls ' + user_input)\n")
    assert _calls(sinks) == ["os.system('ls ' + user_input)"]


def test_a_command_read_from_a_call_is_a_sink() -> None:
    sinks = _sinks("import os\n\nos.system(build_command())\n")
    assert _calls(sinks) == ["os.system(build_command())"]


# --- import aliases -----------------------------------------------------------


def test_an_alias_of_the_subprocess_module_is_resolved() -> None:
    sinks = _sinks("import subprocess as sp\n\nsp.run(user_input, shell=True)\n")
    assert _calls(sinks) == ["sp.run(user_input, shell=True)"]


def test_an_alias_of_the_os_module_is_resolved() -> None:
    sinks = _sinks("import os as operating_system\n\noperating_system.system(user_input)\n")
    assert _calls(sinks) == ["operating_system.system(user_input)"]


def test_an_import_of_a_single_name_is_resolved() -> None:
    sinks = _sinks("from os import system\n\nsystem(user_input)\n")
    assert _calls(sinks) == ["system(user_input)"]


def test_an_aliased_import_of_a_single_name_is_resolved() -> None:
    sinks = _sinks("from subprocess import run as go\n\ngo(user_input, shell=True)\n")
    assert _calls(sinks) == ["go(user_input, shell=True)"]


def test_an_alias_of_the_subprocess_module_keeps_the_argument_list_safe() -> None:
    sinks = _sinks("import subprocess as sp\n\nsp.run(['ls', user_input])\n")
    assert sinks == []


def test_an_import_of_a_single_name_keeps_the_argument_list_safe() -> None:
    sinks = _sinks("from subprocess import run\n\nrun(['ls', user_input])\n")
    assert sinks == []


# --- the report ---------------------------------------------------------------


def test_the_handler_is_the_enclosing_function() -> None:
    sinks = _sinks("import os\n\n\ndef list_files(name: str) -> None:\n    os.system(name)\n")
    assert sinks[0].handler == "list_files"


def test_a_sink_at_module_level_has_no_handler() -> None:
    sinks = _sinks("import os\n\nos.system(user_input)\n")
    assert sinks[0].handler is None


def test_the_sinks_are_reported_in_source_order() -> None:
    sinks = _sinks(
        "import os\n"
        "import subprocess\n"
        "\n"
        "\n"
        "def first(name: str) -> None:\n"
        "    os.system(name)\n"
        "\n"
        "\n"
        "def second(name: str) -> None:\n"
        "    subprocess.run(name, shell=True)\n"
    )
    assert [sink.line for sink in sinks] == [6, 10]
    assert [sink.handler for sink in sinks] == ["first", "second"]


def test_the_finder_is_deterministic() -> None:
    source = "import os\n\nos.system(user_input)\n"
    assert _sinks(source) == _sinks(source)
