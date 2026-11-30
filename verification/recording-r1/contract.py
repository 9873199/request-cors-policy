import asyncio,json,sys
import django
from django.conf import settings
if not settings.configured:settings.configure(SECRET_KEY='public-offline-fixture',ALLOWED_HOSTS=['*'],INSTALLED_APPS=[])
django.setup()
from django.http import HttpResponse
from django.test import RequestFactory,override_settings
from corsheaders.middleware import CorsMiddleware
from corsheaders.policy import CorsPolicy
checks=[];rf=RequestFactory()
def check(name,actual,expected):checks.append({'name':name,'actual':actual,'expected':expected,'passed':actual==expected})
def request(origin='https://one.example',method='GET',headers='X-A',pna=None,actual=False):
    kw={'HTTP_ORIGIN':origin}
    if not actual:kw.update(HTTP_ACCESS_CONTROL_REQUEST_METHOD=method,HTTP_ACCESS_CONTROL_REQUEST_HEADERS=headers)
    if pna is not None:kw['HTTP_ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK']=pna
    return rf.get('/',**kw) if actual else rf.options('/',**kw)
def headers(response):return {k.lower():v for k,v in response.items() if k.lower().startswith('access-control-')}
def config(**kwargs):
    opts=dict(CORS_ALLOW_ALL_ORIGINS=True,CORS_ALLOW_METHODS=['GET','POST','OPTIONS'],CORS_ALLOW_HEADERS=['x-a','x-b'],CORS_ALLOW_CREDENTIALS=True,CORS_ALLOW_PRIVATE_NETWORK=True)
    opts.update(kwargs);return override_settings(**opts)
def policy(context):return CorsPolicy(methods=['GET'],headers=['x-a'],allow_credentials=False,allow_private_network=False)
async def aview(req):await asyncio.sleep(0);return HttpResponse('ok')
def response(req,callback=policy,async_mode=False):
    mw=CorsMiddleware(aview if async_mode else lambda req:HttpResponse('ok'),policy=callback)
    return asyncio.run(mw(req)) if async_mode else mw(req)
def basic():
    for mode in [False,True]:
        tag='async' if mode else 'sync'
        with config():
            seen=[]
            def observe(ctx):seen.append((ctx.origin,sorted(ctx.headers)));return policy(ctx)
            r=response(request(headers='x-A, X-A'),observe,mode)
            check(tag+' allowed origin',r.get('access-control-allow-origin'),'*')
            check(tag+' narrow methods',r.get('access-control-allow-methods'),'GET')
            check(tag+' narrow headers',r.get('access-control-allow-headers'),'x-a')
            check(tag+' credential denial','access-control-allow-credentials' in r,False)
            check(tag+' dedup input',seen,[('https://one.example',['x-a'])])
            for label,req in [('method',request(method='POST')),('extra header',request(headers='X-A,X-B')),('space method',request(method='G ET')),('header delimiter',request(headers='X-A,,X-B')),('userinfo',request(origin='https://u:p@one.example')),('path',request(origin='https://one.example/x')),('multiple',request(origin='https://one.example https://two.example'))]:
                denied=response(req,policy,mode);check(tag+' deny '+label,headers(denied),{});check(tag+' vary '+label,'origin' in denied.get('vary','').lower(),True)
            check(tag+' empty requested headers',response(request(headers=''),policy,mode).get('access-control-allow-origin'),'*')
            def fail(ctx):raise RuntimeError('offline-policy-failure')
            req=request();denied=response(req,fail,mode);check(tag+' callback fail closed',headers(denied),{});check(tag+' callback exception retained',str(getattr(req,'_cors_policy_error',None)),'offline-policy-failure')
            def expand(ctx):return CorsPolicy(methods=['DELETE'],headers=['x-secret'],allow_credentials=True,allow_private_network=True)
            check(tag+' static envelope',headers(response(request(method='DELETE',headers='X-Secret'),expand,mode)),{})
            r=response(request(actual=True),policy,mode);check(tag+' actual credentials','access-control-allow-credentials' in r,False)
    async def concurrent():
        async def byorigin(ctx):
            await asyncio.sleep(.002 if ctx.origin.endswith('one.example') else .001)
            return CorsPolicy(methods=['GET'],headers=['x-a' if ctx.origin.endswith('one.example') else 'x-b'])
        mw=CorsMiddleware(aview,policy=byorigin)
        return await asyncio.gather(mw(request()),mw(request(origin='https://two.example',headers='X-B')))
    with config():
        rs=asyncio.run(concurrent());check('concurrent independent headers',[r.get('access-control-allow-headers') for r in rs],['x-a','x-b'])
def malformed():
    for mode in [False,True]:
        for origin in ['https://bad|host.example','https://bad<host.example','https://bad>host.example']:
            seen=[]
            def observe(ctx):seen.append(ctx.origin);return policy(ctx)
            with config(CORS_ALLOW_ALL_ORIGINS=False,CORS_ALLOWED_ORIGIN_REGEXES=['.*']):r=response(request(origin=origin),observe,mode)
            check(str(mode)+' malformed origin '+origin,headers(r),{})
            check(str(mode)+' malformed origin callback skipped '+origin,seen,[])
def private_network():
    for mode in [False,True]:
        for static_allowed,policy_allowed in [(False,True),(True,False),(True,True)]:
            def choose(ctx):return CorsPolicy(methods=['GET'],headers=['x-a'],allow_credentials=False,allow_private_network=policy_allowed)
            with config(CORS_ALLOW_PRIVATE_NETWORK=static_allowed):r=response(request(pna='true'),choose,mode)
            allowed=static_allowed and policy_allowed
            check(str(mode)+' private-network all-or-none '+str((static_allowed,policy_allowed)),bool(headers(r)),allowed)
            check(str(mode)+' private-network header '+str((static_allowed,policy_allowed)),r.get('access-control-allow-private-network'), 'true' if allowed else None)
if __name__=='__main__':
    mode=sys.argv[1];{'basic':basic,'malformed':malformed,'pna':private_network}[mode]()
    result={'passed':sum(x['passed'] for x in checks),'failed':sum(not x['passed'] for x in checks),'checks':checks,'network_accessed':False}
    if len(sys.argv)>2:open(sys.argv[2],'x',encoding='utf8').write(json.dumps(result,indent=2))
    print(json.dumps(result,indent=2));sys.exit(bool(result['failed']))
