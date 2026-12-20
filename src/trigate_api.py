import sys,json,os,urllib.request
sys.path.insert(0,'/home/hatch/workspace/custom-connectors/custom.coolify/bin')
from client import call
from urllib.parse import urlparse,unquote,quote
st,envs=call('GET','/services/wxxsb9fra1fmzfe3dr1r5bg7/envs')
token=next(e['value'] for e in envs if e['key']=='PACKAGE_TOKEN')
_p=urlparse(os.environ['HTTPS_PROXY'])
_pu=f"http://{quote(unquote(_p.username or ''),safe='')}:{quote(unquote(_p.password or ''),safe='')}@{_p.hostname}:3130"
opener=urllib.request.build_opener(urllib.request.ProxyHandler({'https':_pu,'http':_pu}))
def api(action,body=None,timeout=300):
    req=urllib.request.Request('https://alphaminds.tail20c2b.ts.net:18088/api/'+action,
        data=json.dumps(body or {}).encode(),method='POST',
        headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
    try:
        with opener.open(req,timeout=timeout) as r: return json.loads(r.read())
    except Exception as e:
        return {'ok':False,'error':str(e)[:200]}
if __name__=='__main__':
    action=sys.argv[1]; body=json.loads(sys.argv[2]) if len(sys.argv)>2 else {}
    print(json.dumps(api(action,body),indent=1)[:30000])
