"""Offline reference for the narrowly specified SigV4 fixture requests below.

Independent Python standard-library implementation. No network or credentials
are used. Paths are deliberately simple ASCII and queries have unique keys.
"""
import hashlib
import hmac
import json
from urllib.parse import quote, urlencode

KEY = "AKIDEXAMPLE"
SECRET = "synthetic-reference-secret"
DATE = "20250102T030405Z"
DAY = DATE[:8]


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def mac(key, value):
    return hmac.new(key, value.encode(), hashlib.sha256).digest()


def fixture(method, host, path, query, body, token, service):
    headers = {"host": host, "x-amz-date": DATE}
    if body:
        headers["content-length"] = str(len(body.encode()))
    if token:
        headers["x-amz-security-token"] = token
    if ".s3-control." in host:
        headers["x-amz-account-id"] = "123456789012"
    if service == "s3":
        headers["x-amz-content-sha256"] = digest(body)
    names = sorted(headers)
    signed = ";".join(names)
    canonical_headers = "".join(name + ":" + headers[name] + "\n" for name in names)
    encoded = sorted((quote(k, safe="-_.~"), quote(v, safe="-_.~")) for k, v in query.items())
    canonical_query = "&".join(k + "=" + v for k, v in encoded)
    canonical = "\n".join([method, path, canonical_query, canonical_headers, signed, digest(body)])
    scope = DAY + "/us-east-1/" + service + "/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", DATE, scope, digest(canonical)])
    key = ("AWS4" + SECRET).encode()
    for part in [DAY, "us-east-1", service, "aws4_request"]:
        key = mac(key, part)
    signature = mac(key, to_sign).hex()
    auth = f"AWS4-HMAC-SHA256 Credential={KEY}/{scope}, SignedHeaders={signed}, Signature={signature}"
    url = "https://" + host + path
    if query:
        url += "?" + urlencode(query, quote_via=quote)
    return dict(method=method, url=url, body=body, token=token, service=service, authorization=auth)


cases = [
    fixture("POST", "sts.us-east-1.amazonaws.com", "/", {}, "Action=GetCallerIdentity&Version=2011-06-15", "synthetic-session", "sts"),
    fixture("GET", "examplebucket.s3.us-east-1.amazonaws.com", "/",
            {"list-type": "2", "prefix": "a b/+?"}, "", "", "s3"),
    fixture("GET", "123456789012.s3-control.us-east-1.amazonaws.com", "/v20180820/configuration/publicAccessBlock", {}, "", "", "s3"),
    fixture("GET", "iam.amazonaws.com", "/", {"Action": "ListUsers", "Version": "2010-05-08"}, "", "", "iam"),
]
print(json.dumps(cases, indent=2))
