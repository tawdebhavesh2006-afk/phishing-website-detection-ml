
import hashlib
import hmac
import json

from urllib.parse import urlsplit

from rdap_registry import (
    BOOTSTRAP_FILE,
    get_registered_domain
)


EXPECTED_BOOTSTRAP_HASH = (
    "18CBB40FC575062599A4BE8E1FDECD847"
    "17CF512CAB3B31DFDC785023020926C"
).lower()

MAX_BOOTSTRAP_SIZE = 1024 * 1024


def read_verified_bootstrap():

    with BOOTSTRAP_FILE.open("rb") as file:

        raw_data = file.read(
            MAX_BOOTSTRAP_SIZE + 1
        )

    if len(raw_data) > MAX_BOOTSTRAP_SIZE:

        raise ValueError("Bootstrap file too large.")

    actual_hash = hashlib.sha256(
        raw_data
    ).hexdigest()

    if not hmac.compare_digest(
        actual_hash,
        EXPECTED_BOOTSTRAP_HASH
    ):

        raise ValueError(
            "Bootstrap integrity verification failed."
        )

    return json.loads(raw_data)


def verify_bootstrap_integrity():

    try:

        read_verified_bootstrap()

        return True

    except (OSError, ValueError, RecursionError):

        return False


def is_authorized_rdap_endpoint(url):

    if not isinstance(url, str):

        return False

    if not url or len(url) > 4096:

        return False

    try:

        if "\\" in url or any(
            ch.isspace() or ord(ch) < 32
            or ord(ch) == 127
            for ch in url
        ):

            return False

        parsed = urlsplit(url)

        if parsed.scheme != "https":

            return False

        if (
            not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.port is not None
        ):

            return False

        # Extract the requested registered domain

        domain = parsed.path.rsplit("/", 1)[-1]

        registered_domain = get_registered_domain(
            domain
        )

        if (
            registered_domain is None
            or domain != registered_domain
        ):

            return False

        tld = registered_domain.rsplit(".", 1)[-1]

        # Read and verify the same bootstrap bytes

        data = read_verified_bootstrap()

        if data.get("version") != "1.0":

            return False

        # Initially authorize only reviewed registry bases

        reviewed_bases = {
            "com": "https://rdap.verisign.com/com/v1/",
            "net": "https://rdap.verisign.com/net/v1/",
            "org": "https://rdap.publicinterestregistry.org/rdap/",
            "in": "https://rdap.nixiregistry.in/rdap/",
            "uk": "https://rdap.nominet.uk/uk/"
        }

        base_url = reviewed_bases.get(tld)

        if base_url is None:

            return False

        for suffixes, endpoints in data["services"]:

            if tld in suffixes and base_url in endpoints:

                expected_url = (
                    base_url
                    + "domain/"
                    + registered_domain
                )

                return url == expected_url

        return False

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RecursionError
    ):

        return False
