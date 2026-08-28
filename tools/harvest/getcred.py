"""Take one credential of a given configuration id, end to end. Returns the token string."""
import sess, re, html, json, time, base64
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from joserfc import jwt as jose_jwt
from joserfc.jwk import ECKey

def payload_of(r):
    m = re.search(r'name=["\']payload["\'] value=["\'](.*?)["\']>', r.text, re.S)
    return html.unescape(m.group(1)) if m else None

def take(cred_id, fields):
    import requests, pickle, os
    if os.path.exists(sess.STORE): os.remove(sess.STORE)   # fresh session each time
    r = sess.get('https://issuer.eudiw.dev/credential_offer')
    sess.post('https://issuer.eudiw.dev/display_credential_offer', data={'payload': payload_of(r)})
    r = sess.post('https://backend.issuer.eudiw.dev//credential_offer', data={
        cred_id: cred_id, 'Authorization Code Grant': 'pre_auth_code',
        'credential_offer_URI': 'haip-vci://', 'proceed': 'Submit'})
    fp = payload_of(r)
    if fp is None: raise RuntimeError('no attribute-form payload')
    form = sess.post('https://issuer.eudiw.dev/display_form', data={'payload': fp})
    names = sorted(set(re.findall(r'<input[^>]*name="([^"]+)"', form.text)))
    r = sess.post('https://backend.issuer.eudiw.dev/preauth_form',
                  data={**fields, 'proceed': 'Submit'})
    ap = payload_of(r)
    if ap is None: raise RuntimeError(f'form rejected; fields on page were: {names}')
    r2 = sess.post('https://issuer.eudiw.dev/display_authorization', data={'payload': ap})
    uid = re.search(r'value="([0-9a-f-]{36})" name="user_id"', r2.text).group(1)
    r3 = sess.post('https://backend.issuer.eudiw.dev/form_authorize_generate',
                   data={'user_id': uid, 'proceed': 'Submit'})
    offer = payload_of(r3)
    grant = json.loads(offer)['credential_offer']['grants'][
        'urn:ietf:params:oauth:grant-type:pre-authorized_code']
    r4 = sess.post('https://issuer.eudiw.dev/display_credential_offer_qr_code',
                   data={'payload': offer})
    tx = re.search(r'name="tx_code" value="(\d+)"', r4.text).group(1)
    tok = sess.post('https://issuer.eudiw.dev/oidc/token', data={
        'grant_type': 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
        'pre-authorized_code': grant['pre-authorized_code'], 'tx_code': tx}).json()
    nonce = sess.post('https://backend.issuer.eudiw.dev/nonce').json()['c_nonce']
    k = ec.generate_private_key(ec.SECP256R1())
    key = ECKey.import_key(k.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    proof = jose_jwt.encode({'typ':'openid4vci-proof+jwt','alg':'ES256',
                             'jwk': key.as_dict(private=False)},
        {'aud':'https://issuer.eudiw.dev','iat':int(time.time()),'nonce':nonce}, key)
    c = sess.post('https://backend.issuer.eudiw.dev/credential',
        json={'credential_configuration_id': cred_id, 'proofs': {'jwt': [proof]}},
        headers={'Authorization': 'Bearer ' + tok['access_token']})
    if c.status_code != 200: raise RuntimeError(f'{c.status_code}: {c.text[:300]}')
    return c.json()['credentials'][0]['credential'], k

def claims(tok):
    b = tok.split('~')[0].split('.')[1]
    return json.loads(base64.urlsafe_b64decode(b + '=' * (-len(b) % 4)))
