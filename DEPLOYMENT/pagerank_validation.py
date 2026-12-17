
import math

from rdap_registry import get_registered_domain


def validate_pagerank_response(data, requested_domain):

    try:

        # 1. Validate requested domain

        if not isinstance(requested_domain, str):

            return -1

        requested_domain = (
            requested_domain.strip()
            .lower()
            .rstrip(".")
        )

        requested_domain = (
            requested_domain.encode("idna")
            .decode("ascii")
        )

        registered_domain = get_registered_domain(
            requested_domain
        )

        if registered_domain is None:

            return -1

        # 2. Validate response structure

        if not isinstance(data, dict):

            return -1

        results = data.get("results")

        if not isinstance(results, list):

            return -1

        # 3. Require exactly one result

        if len(results) != 1:

            return -1

        result = results[0]

        if not isinstance(result, dict):

            return -1

        # 4. Validate returned domain

        returned_domain = result.get("domain")

        if not isinstance(returned_domain, str):

            return -1

        returned_domain = (
            returned_domain.strip()
            .lower()
            .rstrip(".")
        )

        returned_domain = (
            returned_domain.encode("idna")
            .decode("ascii")
        )

        allowed_domains = {
            requested_domain,
            registered_domain
        }

        if returned_domain not in allowed_domains:

            return -1

        # 5. Validate domain availability

        found = result.get("found")

        if found is False:

            return 0

        if found is not True:

            return -1

        # 6. Validate PageRank score

        score = result.get("open_page_rank")

        if score is None:

            return -1

        if isinstance(score, bool):

            return -1

        if not isinstance(score, (int, float)):

            return -1

        if not math.isfinite(score):

            return -1

        if not 0 <= score <= 10:

            return -1

        # 7. Preserve model feature calculation

        return round(score)

    except (
        ValueError,
        TypeError,
        OverflowError,
        UnicodeError
    ):

        return -1
