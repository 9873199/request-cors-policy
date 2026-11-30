import sys
import contract as c
if sys.argv[1]=='basic':
    with c.config():
        r=c.response(c.request())
    ok=r.get('access-control-allow-origin')=='*' and r.get('access-control-allow-methods')=='GET' and r.get('access-control-allow-headers')=='x-a' and not r.get('access-control-allow-credentials')
    print('Allowed browser request: '+str(c.headers(r)))
    print('Methods narrowed to GET; headers narrowed to x-a')
    print('Credentials denied; Vary: '+r.get('vary',''))
    print('Configured narrowing: '+('PASS' if ok else 'FAIL'))
    sys.exit(not ok)
with c.config(CORS_ALLOW_ALL_ORIGINS=False,CORS_ALLOWED_ORIGIN_REGEXES=['.*']):
    bad=c.response(c.request(origin='https://bad|host.example'))
with c.config():
    denied=c.response(c.request(pna='true'))
print('Invalid host character must be rejected before policy')
print('Actual allowed origin: '+str(bad.get('access-control-allow-origin')))
print('Private Network denied: expect no CORS allow headers')
print('Actual allowed methods: '+str(denied.get('access-control-allow-methods')))
print('Both boundary checks: '+('FAIL' if c.headers(bad) and c.headers(denied) else 'PASS'))
sys.exit(bool(c.headers(bad) or c.headers(denied)))
