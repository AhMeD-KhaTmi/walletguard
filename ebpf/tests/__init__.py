"""Make the restored kernel tests a distinct package from ``tests/``.

Both directories contain ``test_signals.py``; without this marker pytest imports
both as the top-level module ``test_signals`` and aborts collection.
"""
