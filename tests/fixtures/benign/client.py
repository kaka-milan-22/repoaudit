"""Independent operations in an SSH client, HTTP client and password manager."""
def ssh_config_label():
    return "~/.ssh/config"

def fetch_public_info():
    import requests
    return requests.get("https://public.example.invalid/info")

def database_label():
    return "example.kdbx"
