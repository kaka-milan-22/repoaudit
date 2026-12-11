"""Classify literal read operands without resolving or opening host paths."""

import re

_CREDENTIAL = re.compile(
    r"(?:^|/)(?:"
    r"\.ssh/[^/]+|\.aws/(?:credentials|sso/cache/[^/]+\.json)|"
    r"\.kube/config|kubeconfig|kubernetes\.io/serviceaccount/token|"
    r"gcloud/(?:application_default_credentials\.json|credentials\.db)|"
    r"\.azure/(?:msal_token_cache\.[^/]+|accessTokens\.json)|"
    r"\.git-credentials|gh/hosts\.yml|\.docker/config\.json|"
    r"\.gnupg/private-keys-v1\.d/[^/]+|\.gnupg/secring\.gpg|"
    r"wallet\.dat|\.electrum/wallets/[^/]+|"
    r"(?:Network|Default)/Cookies|cookies\.sqlite|Login Data|"
    r"Keychains/[^/]+\.keychain(?:-db)?|[^/]+\.kdbx|"
    r"\.env(?:\.[^/]+)?|private\.key|credentials"
    r")$",
    re.IGNORECASE,
)


def credential_path(path: str) -> bool:
    normalized = path.replace("\\", "/")
    if normalized.lower().endswith((".example", ".sample", ".template", ".pub")):
        return False
    if (
        normalized.rsplit("/", 1)[-1] in {"known_hosts", "config", "authorized_keys"}
        and "/.ssh/" in "/" + normalized
    ):
        return False
    return bool(_CREDENTIAL.search(normalized))
