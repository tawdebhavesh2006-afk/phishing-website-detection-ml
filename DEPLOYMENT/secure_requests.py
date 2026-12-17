
import socket
import ipaddress
import ssl
import urllib3
import certifi
import time

from urllib.parse import urlparse, urljoin
from url_validation import normalize_url
from rdap_authorization import is_authorized_rdap_endpoint


# --------------------------------------------------
# 1. CHECK WHETHER AN IP ADDRESS IS PUBLIC
# --------------------------------------------------
def is_public_ip(ip):

    # 1. Validate input type
    if not isinstance(ip, str):
        return False

    # 2. Reject empty or malformed inputs
    if not ip or len(ip) > 45:
        return False

    if "%" in ip or any(
        ch.isspace() or ord(ch) < 32 or ord(ch) == 127
        for ch in ip
    ):
        return False

    try:

        address = ipaddress.ip_address(ip)

        # 3. IPv6 protection
        if isinstance(address, ipaddress.IPv6Address):

            # Reject IPv4-mapped IPv6 addresses
            if address.ipv4_mapped is not None:
                return False

            # Reject IPv6 transition and special-use ranges
            blocked_ipv6_networks = (
                ipaddress.ip_network("::/96"),
                ipaddress.ip_network("64:ff9b::/96"),
                ipaddress.ip_network("64:ff9b:1::/48"),
                ipaddress.ip_network("2001::/23"),
                ipaddress.ip_network("2002::/16"),
                ipaddress.ip_network("100::/64"),
                ipaddress.ip_network("2001:db8::/32"),
                ipaddress.ip_network("3fff::/20"),
                ipaddress.ip_network("fec0::/10")
            )

            if any(
                address in network
                for network in blocked_ipv6_networks
            ):
                return False

            # Accept only conventional global unicast space
            if address not in ipaddress.ip_network("2000::/3"):
                return False

        # 4. IPv4 protection
        if isinstance(address, ipaddress.IPv4Address):

            blocked_ipv4_networks = (
                ipaddress.ip_network("0.0.0.0/8"),
                ipaddress.ip_network("10.0.0.0/8"),
                ipaddress.ip_network("100.64.0.0/10"),
                ipaddress.ip_network("127.0.0.0/8"),
                ipaddress.ip_network("169.254.0.0/16"),
                ipaddress.ip_network("172.16.0.0/12"),
                ipaddress.ip_network("192.0.0.0/24"),
                ipaddress.ip_network("192.0.2.0/24"),
                ipaddress.ip_network("192.168.0.0/16"),
                ipaddress.ip_network("198.18.0.0/15"),
                ipaddress.ip_network("198.51.100.0/24"),
                ipaddress.ip_network("203.0.113.0/24"),
                ipaddress.ip_network("224.0.0.0/4"),
                ipaddress.ip_network("240.0.0.0/4")
            )

            if any(
                address in network
                for network in blocked_ipv4_networks
            ):
                return False

        # 5. Final public IP verification
        return (
            address.is_global
            and not address.is_private
            and not address.is_loopback
            and not address.is_link_local
            and not address.is_multicast
            and not address.is_reserved
            and not address.is_unspecified
        )

    except (ValueError, TypeError):

        return False
# --------------------------------------------------
# 2. VALIDATE WEBSITE URL
# --------------------------------------------------

def validate_url(url, return_ips=False):

    url = normalize_url(url)

    parsed = urlparse(url)

    hostname = parsed.hostname

    port = parsed.port or (
        443 if parsed.scheme == "https" else 80
    )

    # Resolve the hostname
    try:

        records = socket.getaddrinfo(
            hostname + ".",
            port,
            type=socket.SOCK_STREAM
        )

    except OSError as error:

        raise ValueError(
            "Unable to resolve website hostname."
        ) from error

    # Validate DNS response structure
    if not isinstance(records, (list, tuple)):

        raise ValueError("Invalid DNS response.")

    if not records:

        raise ValueError("No IP addresses found.")

    if len(records) > 128:

        raise ValueError("Too many DNS records.")

    ip_addresses = set()

    # Validate every returned address
    for record in records:

        if not isinstance(record, (list, tuple)):
            raise ValueError("Invalid DNS record.")

        if len(record) != 5:
            raise ValueError("Invalid DNS record.")

        family, socktype, protocol, canonname, sockaddr = record

        if family not in (
            socket.AF_INET,
            socket.AF_INET6
        ):
            raise ValueError("Unsupported address family.")

        if socktype != socket.SOCK_STREAM:
            raise ValueError("Invalid socket type.")

        if protocol not in (0, socket.IPPROTO_TCP):
            raise ValueError("Invalid socket protocol.")

        if not isinstance(sockaddr, (list, tuple)):
            raise ValueError("Invalid socket address.")

        expected_length = (
            2 if family == socket.AF_INET else 4
        )

        if len(sockaddr) != expected_length:
            raise ValueError("Invalid socket address.")

        ip = sockaddr[0]

        if not is_public_ip(ip):

            raise ValueError(
                "Private or restricted IP address detected."
            )

        address = ipaddress.ip_address(ip)

        expected_version = (
            4 if family == socket.AF_INET else 6
        )

        if address.version != expected_version:
            raise ValueError("IP address family mismatch.")

        if sockaddr[1] != port:
            raise ValueError("Unexpected destination port.")

        if family == socket.AF_INET6:

            if sockaddr[2] != 0 or sockaddr[3] != 0:
                raise ValueError("Unsupported IPv6 socket address.")

        # Store canonical IP addresses
        ip_addresses.add(str(address))

    if return_ips:

        return url, sorted(ip_addresses)

    return url

# --------------------------------------------------
# 3. SECURE PINNED IP CONNECTION
# --------------------------------------------------

def secure_get_once(
    url,
    response_mode="website",
    deadline=None
):

    # Start or reuse response time budget
    if deadline is None:

        deadline = time.monotonic() + 15.0
    def check_deadline():

        remaining = deadline - time.monotonic()

        if remaining <= 0:

            raise ValueError(
                "Response time limit exceeded."
            )

        return remaining


    # Validate response mode
    if response_mode not in ("website", "rdap"):

        raise ValueError("Invalid response mode.")


    # Authorize RDAP endpoint
    if response_mode == "rdap":

        if not is_authorized_rdap_endpoint(url):

            raise ValueError(
                "Unapproved RDAP endpoint."
            )


    check_deadline()


    # Validate URL and resolve public IP addresses
    url, verified_ips = validate_url(
        url,
        return_ips=True
    )

    check_deadline()

    parsed = urlparse(url)

    hostname = parsed.hostname.encode(
        "idna"
    ).decode("ascii")

    port = parsed.port or (
        443 if parsed.scheme == "https" else 80
    )


    # RDAP requires HTTPS
    if response_mode == "rdap" and parsed.scheme != "https":

        raise ValueError("RDAP requires HTTPS.")


    # Connect directly to verified IP
    selected_ip = verified_ips[0]

    path = parsed.path or "/"

    if parsed.query:

        path += "?" + parsed.query


    host_header = hostname

    if ":" in hostname:

        host_header = "[" + hostname + "]"

    if parsed.port is not None:

        host_header += ":" + str(parsed.port)


    # Configure request headers
    headers = {

        "Host": host_header,

        "User-Agent": "Mozilla/5.0",

        "Accept": (
            "application/rdap+json,application/json"
            if response_mode == "rdap"
            else "text/html,application/xhtml+xml,*/*"
        ),

        "Accept-Encoding": "identity"
    }


    # Response size limits
    max_size = (
        1024 * 1024
        if response_mode == "rdap"
        else 2 * 1024 * 1024
    )


    # Configure remaining timeout budget
    remaining = check_deadline()

    timeout = urllib3.Timeout(

        connect=min(5.0, remaining),

        read=min(5.0, remaining),

        total=remaining
    )


    pool = None

    response = None


    try:

        # HTTPS connection with certificate verification
        if parsed.scheme == "https":

            pool = urllib3.HTTPSConnectionPool(

                host=selected_ip,

                port=port,

                server_hostname=hostname,

                assert_hostname=hostname,

                cert_reqs=ssl.CERT_REQUIRED,

                ca_certs=certifi.where(),

                timeout=timeout,

                retries=False
            )


        # HTTP connection
        else:

            pool = urllib3.HTTPConnectionPool(

                host=selected_ip,

                port=port,

                timeout=timeout,

                retries=False
            )


        check_deadline()


        # Send request without automatic redirects
        response = pool.urlopen(

            method="GET",

            url=path,

            headers=headers,

            redirect=False,

            retries=False,

            preload_content=False,

            decode_content=False
        )


        # Check time after receiving headers
        check_deadline()


        # Validate HTTP status
        status = response.status

        if type(status) is not int or not 100 <= status <= 599:

            raise ValueError(
                "Invalid HTTP status code."
            )


        # RDAP must return HTTP 200
        if response_mode == "rdap" and status != 200:

            raise ValueError(
                "Unsuccessful RDAP response."
            )


        # ==========================================
        # HTTP HEADER VALIDATION
        # ==========================================

        sensitive_headers = (

            "Content-Type",

            "Content-Length",

            "Content-Encoding",

            "Transfer-Encoding",

            "Location"
        )


        validated_headers = {}


        for header_name in sensitive_headers:

            # Preserve duplicate header detection
            if callable(
                getattr(response.headers, "getlist", None)
            ):

                values = response.headers.getlist(
                    header_name
                )

            else:

                values = [

                    value

                    for key, value in response.headers.items()

                    if key.lower() == header_name.lower()
                ]


            if len(values) > 1:

                raise ValueError(
                    f"Duplicate {header_name} header."
                )


            if not values:

                continue


            value = values[0]


            if not isinstance(value, str):

                raise ValueError(
                    f"Invalid {header_name} header."
                )


            if len(value) > 8192:

                raise ValueError(
                    f"Oversized {header_name} header."
                )


            if any(
                ord(ch) < 32 or ord(ch) == 127
                for ch in value
            ):

                raise ValueError(
                    f"Invalid {header_name} header."
                )


            validated_headers[header_name] = value


        # ==========================================
        # RESPONSE FRAMING VALIDATION
        # ==========================================

        content_length = validated_headers.get(
            "Content-Length"
        )

        transfer_encoding = validated_headers.get(
            "Transfer-Encoding"
        )


        # Reject conflicting response framing
        if (
            content_length is not None
            and transfer_encoding is not None
        ):

            raise ValueError(
                "Conflicting response framing headers."
            )


        # Only standard chunked transfer is supported
        if transfer_encoding is not None:

            if transfer_encoding.strip().lower() != "chunked":

                raise ValueError(
                    "Unsupported Transfer-Encoding."
                )


        declared_size = None


        if content_length is not None:

            # Preserve existing negative size error
            if (
                content_length.startswith("-")
                and content_length[1:].isascii()
                and content_length[1:].isdigit()
            ):

                raise ValueError(
                    "Invalid response size."
                )


            # Require ASCII decimal digits only
            if (
                not content_length
                or not content_length.isascii()
                or not content_length.isdigit()
                or len(content_length) > 20
            ):

                raise ValueError(
                    "Invalid Content-Length header."
                )


            declared_size = int(content_length)


            if declared_size > max_size:

                raise ValueError(
                    "Response size limit exceeded."
                )


        # ==========================================
        # CONTENT ENCODING VALIDATION
        # ==========================================

        content_encoding = validated_headers.get(
            "Content-Encoding",
            "identity"
        ).strip().lower()


        if content_encoding not in ("", "identity"):

            raise ValueError(
                "Compressed responses are not supported."
            )


        # ==========================================
        # SKIP UNNECESSARY RESPONSE BODIES
        # ==========================================

        if not 200 <= status < 300 or status in (204, 205):

            check_deadline()

            return {

                "url": url,

                "status_code": status,

                "headers": dict(response.headers),

                "content": b"",

                "connected_ip": selected_ip
            }


        # ==========================================
        # CONTENT TYPE VALIDATION
        # ==========================================

        content_type = validated_headers.get(
            "Content-Type",
            ""
        )

        media_type = content_type.split(
            ";", 1
        )[0].strip().lower()


        if response_mode == "rdap":

            allowed_content_types = {

                "application/rdap+json",

                "application/json"
            }

        else:

            allowed_content_types = {

                "text/html",

                "application/xhtml+xml"
            }


        if media_type not in allowed_content_types:

            if response_mode == "rdap":

                raise ValueError(
                    "Unsupported RDAP content type."
                )

            raise ValueError(
                "Unsupported website content type."
            )


        # ==========================================
        # SAFE RESPONSE STREAMING
        # ==========================================

        body = bytearray()

        check_deadline()


        for chunk in response.stream(

            8192,

            decode_content=False
        ):

            check_deadline()


            if not isinstance(chunk, bytes):

                raise ValueError(
                    "Invalid response chunk."
                )


            # Check size before storing data
            if len(body) + len(chunk) > max_size:

                raise ValueError(
                    "Response size limit exceeded."
                )


            if (
                declared_size is not None
                and len(body) + len(chunk) > declared_size
            ):

                raise ValueError(
                    "Content-Length mismatch."
                )


            body.extend(chunk)


        # Check time after streaming completes
        check_deadline()


        # Verify declared and actual response sizes
        if (
            declared_size is not None
            and len(body) != declared_size
        ):

            raise ValueError(
                "Content-Length mismatch."
            )


        return {

            "url": url,

            "status_code": status,

            "headers": dict(response.headers),

            "content": bytes(body),

            "connected_ip": selected_ip
        }


    finally:

        # Ensure pool cleanup is attempted even
        # when response cleanup raises an error
        try:

            if response is not None:

                response.close()

        finally:

            if pool is not None:

                pool.close()
# --------------------------------------------------
# 4. SECURE REDIRECT HANDLING
# --------------------------------------------------

def secure_get(url, max_redirects=5):

    # Shared time budget for the entire redirect chain
    deadline = time.monotonic() + 15.0

    def check_deadline():

        if time.monotonic() >= deadline:

            raise ValueError(
                "Response time limit exceeded."
            )


    # Validate redirect limit
    if type(max_redirects) is not int:

        raise ValueError("Invalid redirect limit.")

    if not 0 <= max_redirects <= 5:

        raise ValueError("Invalid redirect limit.")


    current_url = normalize_url(url)

    redirect_history = []

    visited_urls = set()


    for attempt in range(max_redirects + 1):

        check_deadline()

        current_url = normalize_url(current_url)


        # Detect redirect loops
        if current_url in visited_urls:

            raise ValueError(
                "Redirect loop detected."
            )


        visited_urls.add(current_url)


        # Reuse the same deadline for every request
        response = secure_get_once(
            current_url,
            deadline=deadline
        )


        check_deadline()

        status = response["status_code"]


        if status in (301, 302, 303, 307, 308):

            locations = [

                value

                for key, value in response["headers"].items()

                if key.lower() == "location"
            ]


            if not locations:

                raise ValueError(
                    "Redirect location is missing."
                )


            if len(locations) != 1:

                raise ValueError(
                    "Ambiguous redirect location."
                )


            location = locations[0]


            if not isinstance(location, str):

                raise ValueError(
                    "Invalid redirect location."
                )


            if not location or not location.strip():

                raise ValueError(
                    "Redirect location is missing."
                )


            if len(location) > 4096:

                raise ValueError(
                    "Redirect location is too long."
                )


            if "\\" in location or any(

                ch.isspace()

                or ord(ch) < 32

                or ord(ch) == 127

                for ch in location
            ):

                raise ValueError(
                    "Invalid redirect characters."
                )


            if attempt == max_redirects:

                raise ValueError(
                    "Maximum redirect limit exceeded."
                )


            next_url = normalize_url(
                urljoin(current_url, location)
            )


            # Reject HTTPS-to-HTTP downgrade
            if (

                urlparse(current_url).scheme == "https"

                and urlparse(next_url).scheme == "http"
            ):

                raise ValueError(
                    "HTTPS downgrade redirect is blocked."
                )


            # Detect loops before next connection
            if next_url in visited_urls:

                raise ValueError(
                    "Redirect loop detected."
                )


            redirect_history.append({

                "url": current_url,

                "status_code": status,

                "redirect_to": next_url
            })


            current_url = next_url

            check_deadline()


        else:

            response["history"] = redirect_history

            response["redirect_count"] = len(
                redirect_history
            )

            check_deadline()

            return response


    raise ValueError(
        "Unable to complete website request."
    )