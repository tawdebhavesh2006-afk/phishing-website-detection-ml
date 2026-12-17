import re
import ipaddress

from urllib.parse import urlsplit, urlunsplit


MAX_URL_LENGTH = 4096

RESTRICTED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".onion",
    ".test",
    ".invalid"
)


def normalize_url(url):

    # 1. Validate input type
    if not isinstance(url, str):
        raise ValueError("Please enter a valid URL.")

    # 2. Validate URL length
    if len(url) > MAX_URL_LENGTH:
        raise ValueError("Invalid URL length.")

    # Reject control characters before stripping
    if any(
        ord(ch) < 32 or ord(ch) == 127
        for ch in url
    ):
        raise ValueError("Invalid URL characters.")

    url = url.strip()

    if not url:
        raise ValueError("Invalid URL length.")

    # 3. Reject unsafe characters
    if "\\" in url or any(
        ch.isspace() for ch in url
    ):
        raise ValueError("Invalid URL characters.")

    # 4. Add default HTTPS scheme
    if "://" not in url:
        url = "https://" + url

    # 5. Parse URL
    parsed = urlsplit(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError(
            "Only HTTP and HTTPS are allowed."
        )

    # 6. Reject embedded credentials
    if (
        parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError(
            "Embedded credentials are not allowed."
        )

    if not parsed.hostname:
        raise ValueError("Invalid hostname.")

    # 7. Validate URL authority
    authority = parsed.netloc

    if "%" in authority:
        raise ValueError(
            "Encoded hostnames are not supported."
        )

    if "[" in authority or "]" in authority:
        raise ValueError(
            "Direct IP addresses are not supported."
        )

    if authority.count(":") > 1:
        raise ValueError("Invalid URL authority.")

    if ":" in authority:

        port_text = authority.rsplit(":", 1)[1]

        if not re.fullmatch(r"[0-9]{1,5}", port_text):
            raise ValueError("Invalid port format.")

    # 8. Normalize hostname
    hostname = parsed.hostname.lower()

    try:

        hostname = (
            hostname.encode("idna")
            .decode("ascii")
            .lower()
        )

    except UnicodeError:

        raise ValueError(
            "Invalid international hostname."
        )

    # Allow one trailing DNS root dot
    if hostname.endswith("."):
        hostname = hostname[:-1]

    if not hostname or hostname.endswith("."):
        raise ValueError("Invalid hostname.")

    # 9. Reject direct IP addresses
    try:

        ipaddress.ip_address(hostname)

    except ValueError:

        pass

    else:

        raise ValueError(
            "Direct IP addresses are not supported."
        )

    # 10. Validate hostname length
    if len(hostname) > 253:
        raise ValueError("Hostname is too long.")

    # 11. Reject restricted hostnames
    if (
        hostname == "localhost"
        or hostname == "home.arpa"
        or hostname.endswith(RESTRICTED_SUFFIXES)
    ):
        raise ValueError("Restricted hostname.")

    # 12. Validate hostname labels
    labels = hostname.split(".")

    if len(labels) < 2:
        raise ValueError(
            "A public domain name is required."
        )

    for label in labels:

        if not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
            label
        ):
            raise ValueError("Invalid domain name.")

    # 13. Validate domain suffix
    if not re.fullmatch(
        r"(?:[a-z]{2,63}|xn--[a-z0-9-]+)",
        labels[-1]
    ):
        raise ValueError("Invalid domain suffix.")

    # 14. Validate website port
    port = parsed.port

    expected_port = (
        443 if parsed.scheme == "https" else 80
    )

    if port is not None and port != expected_port:
        raise ValueError("Unsupported website port.")

    # 15. Validate request path
    path = parsed.path or "/"

    if path.startswith("//"):
        raise ValueError("Ambiguous request path.")

    # 16. Validate percent encoding
    for component in (
        path,
        parsed.query,
        parsed.fragment
    ):

        if re.search(
            r"%(?![0-9a-fA-F]{2})",
            component
        ):
            raise ValueError(
                "Invalid percent encoding."
            )

    # 17. Construct normalized network URL
    normalized_url = urlunsplit((
        parsed.scheme,
        hostname,
        path,
        parsed.query,
        ""
    ))

    # 18. Validate final URL length
    if len(normalized_url) > MAX_URL_LENGTH:
        raise ValueError(
            "Normalized URL is too long."
        )

    return normalized_url