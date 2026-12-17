
import json
import re

from pathlib import Path
from urllib.parse import urlsplit

import tldextract

from url_validation import normalize_url


BASE_DIR = Path(__file__).resolve().parent

BOOTSTRAP_FILE = BASE_DIR / "iana_rdap_dns.json"


# Offline registered domain extraction

offline_tldextract = tldextract.TLDExtract(
    suffix_list_urls=(),
    fallback_to_snapshot=True
)


# Load registry mappings

def load_registry_mapping():

    mapping = {}

    with BOOTSTRAP_FILE.open(
        "rb"
    ) as file:

        raw_data = file.read(1024 * 1024 + 1)

    if len(raw_data) > 1024 * 1024:

        raise ValueError("Bootstrap file too large.")

    data = json.loads(raw_data)

    if not isinstance(data, dict):

        raise ValueError("Invalid bootstrap data.")

    if data.get("version") != "1.0":

        raise ValueError("Unsupported bootstrap version.")

    services = data.get("services")

    if not isinstance(services, list):

        raise ValueError("Invalid registry services.")

    for service in services:

        if (
            not isinstance(service, list)
            or len(service) != 2
        ):

            raise ValueError("Invalid registry service.")

        suffixes, endpoints = service

        if (
            not isinstance(suffixes, list)
            or not isinstance(endpoints, list)
        ):

            raise ValueError("Invalid registry mapping.")

        approved_candidates = []

        for endpoint in endpoints:

            if not isinstance(endpoint, str):

                continue

            try:

                if any(
                    ch.isspace() or ord(ch) < 32
                    for ch in endpoint
                ):

                    continue

                if "\\" in endpoint:

                    continue

                parsed = urlsplit(endpoint)

                if parsed.scheme != "https":

                    continue

                if (
                    not parsed.hostname
                    or parsed.username is not None
                    or parsed.password is not None
                    or parsed.query
                    or parsed.fragment
                ):

                    continue

                if parsed.port not in (None, 443):

                    continue

                if normalize_url(endpoint) != endpoint:

                    continue

                if not re.fullmatch(
                    r"/[a-zA-Z0-9_/-]*",
                    parsed.path
                ):

                    continue

                if "//" in parsed.path:

                    continue

                endpoint = endpoint.rstrip("/") + "/"

                if endpoint not in approved_candidates:

                    approved_candidates.append(endpoint)

            except (ValueError, UnicodeError):

                continue

        for suffix in suffixes:

            if not isinstance(suffix, str):

                continue

            suffix = suffix.lower()

            if not re.fullmatch(
                r"(?:[a-z]{2,63}|xn--[a-z0-9-]+)",
                suffix
            ):

                continue

            if approved_candidates:

                existing = mapping.setdefault(suffix, [])

                for endpoint in approved_candidates:

                    if endpoint not in existing:

                        existing.append(endpoint)

    return mapping


# Extract registered domain

def get_registered_domain(hostname):

    if not isinstance(hostname, str):

        return None

    hostname = hostname.strip().lower().rstrip(".")

    if not hostname:

        return None

    try:

        normalized = normalize_url(
            "https://" + hostname
        )

        parsed = urlsplit(normalized)

        if (
            parsed.path != "/"
            or parsed.query
            or any(ch in hostname for ch in "/:@?#\\")
        ):

            return None

        extracted = offline_tldextract(
            parsed.hostname
        )

        registered_domain = (
            extracted.top_domain_under_public_suffix
        )

        if not registered_domain:

            return None

        return registered_domain

    except (ValueError, UnicodeError):

        return None


# Select candidate RDAP endpoint

def get_rdap_endpoint(hostname):

    registered_domain = get_registered_domain(
        hostname
    )

    if registered_domain is None:

        return None

    tld = registered_domain.rsplit(".", 1)[-1]

    mapping = load_registry_mapping()

    endpoints = mapping.get(tld)

    if not endpoints:

        return None

    base_url = endpoints[0]

    return base_url + "domain/" + registered_domain
