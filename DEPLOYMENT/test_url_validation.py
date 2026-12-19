from url_validation import normalize_url

test_cases = [
    ("google.com", True),
    ("www.youtube.com", True),
    ("https://studio.youtube.com", True),
    ("https://github.com", True),
    ("https://www.wikipedia.org", True),
    ("https://example.com/products?id=10", True),
    ("http://example.com", True),
    ("", False),
    (None, False),
    ("abc123", False),
    ("http://localhost", False),
    ("http://127.0.0.1", False),
    ("http://192.168.1.1", False),
    ("http://10.0.0.1", False),
    ("http://169.254.169.254", False),
    ("http://[::1]", False),
    ("ftp://example.com", False),
    ("https://example.com:8080", False),
    ("https://user:password@example.com", False),
    ("https://server.local", False),
    ("https://server.internal", False),
    ("https://example.invalid", False),
    ("https://exam ple.com", False),
    ("https://-example.com", False),
    ("https://example.com:80", False),
]

passed = 0

print("DYNAMIC URL VALIDATION TEST")
print("=" * 60)

for url, expected in test_cases:

    try:
        normalized = normalize_url(url)
        allowed = True
        result = normalized

    except ValueError as error:
        allowed = False
        result = str(error)

    success = allowed == expected

    if success:
        passed += 1

    print("Input:", repr(url))
    print("Result:", result)
    print("Status:", "PASS" if success else "FAIL")
    print("-" * 60)

print("Total tests:", len(test_cases))
print("Passed tests:", passed)
print("Failed tests:", len(test_cases) - passed)

if passed == len(test_cases):
    print("DYNAMIC URL VALIDATION TEST: PASS")
else:
    print("DYNAMIC URL VALIDATION TEST: FAIL")
    raise SystemExit(1)