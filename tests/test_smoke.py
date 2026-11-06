def test_imports_and_pydantic_v2():
    import fastapi  # noqa: F401
    import httpx  # noqa: F401
    import websockets  # noqa: F401
    import pydantic

    assert pydantic.VERSION.split(".")[0] == "2"
