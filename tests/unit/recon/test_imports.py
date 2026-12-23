"""Tests for the classification of the imports of a target."""

from raksa_core.recon.imports import (
    SANDBOX_MODULES,
    classify_imports,
    distribution_name,
    missing_dependencies,
    sandbox_requirements,
)

MAIN = "app/main.py"
HELPERS = "app/helpers.py"


def test_a_standard_library_import_is_not_missing() -> None:
    imports = classify_imports({MAIN: "import os\nfrom pathlib import Path\n"})

    assert [info.kind for info in imports] == ["stdlib", "stdlib"]
    assert missing_dependencies(imports) == []


def test_an_allowed_import_is_not_missing() -> None:
    source = "import fastapi\nfrom starlette.responses import JSONResponse\n"

    imports = classify_imports({MAIN: source})

    assert [info.kind for info in imports] == ["allowed", "allowed"]
    assert missing_dependencies(imports) == []


def test_the_allowlist_is_the_nine_modules_the_issue_lists() -> None:
    allowed = frozenset(
        {
            "fastapi",
            "starlette",
            "uvicorn",
            "pydantic",
            "httpx",
            "jwt",
            "multipart",
            "sqlalchemy",
            "aiosqlite",
        }
    )

    assert set(SANDBOX_MODULES) == allowed


def test_the_sandbox_requirements_are_the_distributions_of_the_allowlist() -> None:
    assert sandbox_requirements() == [
        "aiosqlite",
        "fastapi",
        "httpx",
        "pydantic",
        "pyjwt",
        "python-multipart",
        "sqlalchemy",
        "starlette",
        "uvicorn",
    ]


def test_an_unknown_import_is_missing() -> None:
    imports = classify_imports({MAIN: "import numpy\n"})

    assert [info.kind for info in imports] == ["missing"]
    assert missing_dependencies(imports) == ["numpy"]


def test_a_missing_dependency_is_reported_with_its_distribution_name() -> None:
    imports = classify_imports({MAIN: "import yaml\n"})

    assert missing_dependencies(imports) == ["pyyaml"]


def test_jwt_is_the_distribution_pyjwt() -> None:
    assert distribution_name("jwt") == "pyjwt"


def test_multipart_is_the_distribution_python_multipart() -> None:
    assert distribution_name("multipart") == "python-multipart"


def test_a_module_of_the_target_is_local() -> None:
    files = {MAIN: "from app.helpers import helper\n", HELPERS: "def helper() -> None: ...\n"}

    imports = classify_imports(files)

    assert [info.kind for info in imports] == ["local"]
    assert missing_dependencies(imports) == []


def test_a_relative_import_is_local() -> None:
    imports = classify_imports({MAIN: "from .helpers import helper\n"})

    assert [info.kind for info in imports] == ["local"]
    assert missing_dependencies(imports) == []


def test_an_import_inside_a_try_that_catches_import_error_is_optional() -> None:
    source = "try:\n    import numpy\nexcept ImportError:\n    numpy = None\n"

    imports = classify_imports({MAIN: source})

    assert [info.kind for info in imports] == ["missing"]
    assert [info.optional for info in imports] == [True]
    assert missing_dependencies(imports) == []


def test_an_import_under_type_checking_is_optional() -> None:
    source = "from typing import TYPE_CHECKING\n\nif TYPE_CHECKING:\n    import numpy\n"

    imports = classify_imports({MAIN: source})

    assert [info.kind for info in imports] == ["stdlib", "missing"]
    assert [info.optional for info in imports] == [False, True]
    assert missing_dependencies(imports) == []


def test_a_try_that_catches_another_error_does_not_make_the_import_optional() -> None:
    source = "try:\n    import numpy\nexcept ValueError:\n    numpy = None\n"

    imports = classify_imports({MAIN: source})

    assert [info.optional for info in imports] == [False]
    assert missing_dependencies(imports) == ["numpy"]


def test_an_import_that_is_also_used_without_a_guard_is_missing() -> None:
    files = {
        MAIN: "try:\n    import numpy\nexcept ImportError:\n    numpy = None\n",
        HELPERS: "import numpy\n",
    }

    imports = classify_imports(files)

    assert missing_dependencies(imports) == ["numpy"]


def test_a_missing_dependency_is_reported_once() -> None:
    files = {MAIN: "import numpy\n", HELPERS: "import numpy\n"}

    imports = classify_imports(files)

    assert missing_dependencies(imports) == ["numpy"]


def test_the_missing_dependencies_are_sorted() -> None:
    files = {MAIN: "import numpy\nimport requests\n"}

    imports = classify_imports(files)

    assert missing_dependencies(imports) == ["numpy", "requests"]


def test_the_file_and_the_line_of_an_import_are_kept() -> None:
    imports = classify_imports({MAIN: "import os\n\nimport numpy\n"})

    assert [(info.file, info.line) for info in imports] == [(MAIN, 1), (MAIN, 3)]


def test_a_file_that_does_not_parse_does_not_crash_the_scan() -> None:
    imports = classify_imports({MAIN: "def broken(:\n"})

    assert imports == []


def test_a_handler_that_reraises_does_not_make_the_import_optional() -> None:
    source = "try:\n    import numpy\nexcept ImportError:\n    raise\n"

    imports = classify_imports({MAIN: source})

    assert [info.optional for info in imports] == [False]
    assert missing_dependencies(imports) == ["numpy"]


def test_a_well_known_module_is_reported_with_its_distribution_name() -> None:
    files = {MAIN: "import PIL\nimport sklearn\nimport bs4\n"}

    imports = classify_imports(files)

    assert missing_dependencies(imports) == ["beautifulsoup4", "pillow", "scikit-learn"]


def test_an_expression_that_is_nested_too_deeply_does_not_crash_the_scan() -> None:
    files = {
        MAIN: "x = " + "+".join(["1"] * 2000) + "\n",
        HELPERS: "import numpy\n",
    }

    imports = classify_imports(files)

    assert [info.module for info in imports] == ["numpy"]


def test_an_elif_chain_that_is_long_does_not_crash_the_scan() -> None:
    branches = "\n".join(f"elif value == {index}:\n    pass" for index in range(800))
    files = {
        MAIN: "if value == 0:\n    pass\n" + branches + "\nelse:\n    import numpy\n",
        HELPERS: "import numpy\n",
    }

    imports = classify_imports(files)

    assert [info.file for info in imports] == [HELPERS, MAIN]


def test_a_file_that_is_too_deeply_nested_to_be_parsed_does_not_crash_the_scan() -> None:
    branches = "\n".join(f"elif value == {index}:\n    pass" for index in range(8000))
    files = {
        MAIN: "if value == 0:\n    pass\n" + branches + "\nelse:\n    pass\n",
        HELPERS: "import numpy\n",
    }

    imports = classify_imports(files)

    assert [info.file for info in imports] == [HELPERS]
