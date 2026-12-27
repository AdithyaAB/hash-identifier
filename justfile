set positional-arguments

default:
    @just --list

# just run -- '<hash>'
run *args:
    @uv run hashid "$@"

test:
    uv run --extra dev pytest

lint:
    uv run --extra dev ruff check .
    uv run --extra dev mypy hash_identifier.py
