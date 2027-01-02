from threatgraph.ingestion.indicators import find_indicators


def test_indicators():
    text = (
        r"cve-2021-44228 from 198.51.100[.]7, hxxps://evil\[.\]com/a.php) and bad[.]example[.]org. "
        "Version 1.2.3.4.5, private 192.168.1.1, see https://vendor.com and 8.8.8.8. "
        "MD5 D41D8CD98F00B204E9800998ECF8427E"
    )
    assert [(i["kind"], i["value"]) for i in find_indicators(text)] == [
        ("cve", "CVE-2021-44228"),
        ("hash", "d41d8cd98f00b204e9800998ecf8427e"),
        ("url", "https://evil.com/a.php"),
        ("domain", "bad.example.org"),
        ("ip", "198.51.100.7"),
        ("ip", "8.8.8.8"),
    ]
