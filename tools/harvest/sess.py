"""A session that survives between shell calls, so I can explore one step at a time.

Deliberately unhurried: a delay before every request, one request per invocation unless a
redirect chain carries it further. This is the Commission's public test issuer and is meant to be
hit by developers, but there is no reason to hammer it.
"""
import pickle, os, sys, time, re
import requests

STORE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "session.pkl")
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/141.0.0.0 Safari/537.36")

def load():
    if os.path.exists(STORE):
        with open(STORE, "rb") as fh:
            return pickle.load(fh)
    s = requests.Session()
    s.headers.update({"User-Agent": UA,
                      "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                      "Accept-Language": "en-GB,en;q=0.9"})
    return s

def save(s):
    with open(STORE, "wb") as fh:
        pickle.dump(s, fh)

def show(r, body_chars=3000):
    print(f"--- {r.status_code} {r.url}")
    if r.history:
        for h in r.history:
            print(f"    redirect {h.status_code} <- {h.url}")
    ct = r.headers.get("content-type", "")
    print(f"    content-type: {ct}  len={len(r.content)}")
    for k in ("location", "set-cookie"):
        if k in r.headers:
            print(f"    {k}: {r.headers[k][:300]}")
    text = r.text
    # Surface the things that matter in an OpenID4VCI flow.
    for pat, label in [
        (r"openid-credential-offer://[^\s\"'<>]+", "OFFER DEEPLINK"),
        (r"pre-authorized_code", "PRE-AUTH GRANT"),
        (r"\beyJ[A-Za-z0-9_-]{20,}", "JWT-LIKE"),
    ]:
        for m in re.findall(pat, text)[:3]:
            print(f"    [{label}] {m[:400]}")
    print(text[:body_chars])

def forms(r):
    """Every form on the page, with its action, method and inputs."""
    for f in re.findall(r"<form[^>]*>.*?</form>", r.text, re.S | re.I):
        action = re.search(r'action=["\']([^"\']*)', f, re.I)
        method = re.search(r'method=["\']([^"\']*)', f, re.I)
        print(f"FORM action={action.group(1) if action else '(self)'} "
              f"method={method.group(1) if method else 'GET'}")
        for inp in re.findall(r"<(?:input|select|option|button)[^>]*>", f, re.I):
            print("   ", inp.strip()[:220])

def get(url, **kw):
    s = load(); time.sleep(2)
    r = s.get(url, timeout=30, **kw); save(s); return r

def post(url, data=None, **kw):
    s = load(); time.sleep(2)
    r = s.post(url, data=data, timeout=30, **kw); save(s); return r
