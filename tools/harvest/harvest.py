"""Take one credential of each SD-JWT VC type and record what came back."""
import json, re, sys, traceback
import getcred, sess

# Field sets discovered by reading each type's own form. Unknown ones get probed and reported.
FIELDS = {
 'eu.europa.ec.eudi.ehic_sd_jwt_vc': {
   'authentic_source[0][id]':'TEST-SRC','authentic_source[0][name]':'Bakobo Test',
   'ending_date':'2027-08-28','personal_administrative_number':'BAKOBO-TEST',
   'starting_date':'2026-08-28'},
 'eu.europa.ec.eudi.pid_vc_sd_jwt': {
   'family_name':'Testsson','given_name':'Bakobo','birthdate':'1990-01-01',
   'nationalities[0][country_code]':'FC'},
}

def probe(cred_id):
    """Return the form field names this credential type asks for."""
    import os
    if os.path.exists(sess.STORE): os.remove(sess.STORE)
    r = sess.get('https://issuer.eudiw.dev/credential_offer')
    sess.post('https://issuer.eudiw.dev/display_credential_offer',
              data={'payload': getcred.payload_of(r)})
    r = sess.post('https://backend.issuer.eudiw.dev//credential_offer', data={
        cred_id: cred_id, 'Authorization Code Grant': 'pre_auth_code',
        'credential_offer_URI': 'haip-vci://', 'proceed': 'Submit'})
    fp = getcred.payload_of(r)
    if fp is None: return None, None
    spec = json.loads(fp)
    form = sess.post('https://issuer.eudiw.dev/display_form', data={'payload': fp})
    names = [n for n in sorted(set(re.findall(r'<input[^>]*name="([^"]+)"', form.text)))
             if n not in ('payload',)]
    return names, spec.get('mandatory_attributes', {})

if __name__ == '__main__':
    for cred in sys.argv[1:]:
        try:
            names, mandatory = probe(cred)
            print(f'=== {cred}')
            print('   mandatory:', list(mandatory or {}))
            print('   fields:', names)
        except Exception as e:
            print(f'=== {cred}  PROBE FAILED: {e}')
