__all__ = ["greet"]

def greet(name: str) -> str:
    """Return a simple greeting."""
    name = (name or "").strip()
    return f"Hello, {name or 'world'}!"
