"""Publisher. Only three fixed public paths are ever read from the data branch."""
import base64, json, os, re, time
from pathlib import Path
from gate import *

REPO='gintskalns/mathlab-release-pages-pilot'
def policy():
    conf=Path('.github/workflows')
    check(sorted(f.name for f in conf.iterdir())==['checks.yml','pages.yml'],'workflow inventory')
    pub=(conf/'pages.yml').read_text()
    ci=(conf/'checks.yml').read_text()
    check('write' not in ci and pub.count(': write')==2,'grant scope')
    check('repository_dispatch:' in pub and 'workflow_dispatch:' not in pub and 'schedule:' not in pub,'triggers')
    check(pub.count('environment: github-pages')==1 and pub.count('persist-credentials: false')==2,'deploy job')
    pins=re.findall(r'(?m)^\s*uses: (\S+)',ci+'\n'+pub)
    check('secrets.' not in ci+pub and Counter(pins)==Counter({'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1':3,'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9':1}),'pin')
def check_event(event):
    check(event['action']=='lesson-approved' and event['sender']['id']==265614027 and event['repository']['id']==1516985851,'event')
    p=event['client_payload']
    check(set(p)=={'t','nonce','digest','v'} and p['v'] in ALLOWED,'payload')
    for key,n in [('t',40),('nonce',32),('digest',64)]:
        check(re.fullmatch('[a-f0-9]{%s}'%n,p[key]),'event syntax')
    return p
def read_stage(get,t):
    check(get('/git/ref/heads/delivery')['object']['sha']==t,'data tip')
    tree=get('/git/trees/'+t+'?recursive=1')
    valid={k:'blob' for k in PATHS}
    valid['matricu-darbnica']='tree'
    check(not tree['truncated'] and len(tree['tree'])==4 and {row['path']:row['type'] for row in tree['tree']}==valid,'public tree')
    result={}
    for row in tree['tree']:
        if row['type']=='blob':
            check(row['mode']=='100644' and 0<row['size']<=4000000,'file mode')
            result[row['path']]=base64.b64decode(get('/git/blobs/'+row['sha'])['content'])
    return result
def invoke(mode):
    policy()
    if mode=='checks':
        print('Verified publisher inventory and deployment restrictions')
        return
    env=os.environ
    p=check_event(json.loads(Path(env['GITHUB_EVENT_PATH']).read_bytes()))
    t,v,nonce,d=p['t'],p['v'],p['nonce'],p['digest']
    run,k,head=int(env['GITHUB_RUN_ID']),int(env['GITHUB_RUN_ATTEMPT']),env['GITHUB_SHA']
    check(k==1 and env['GITHUB_REF']=='refs/heads/main','run context')
    def get(path,body=None,binary=False):
        return api(REPO,env['GH_TOKEN'],path,body,binary)
    def fresh():
        check(get('/git/ref/heads/main')['object']['sha']==head,'publisher tip')
        check(get('/git/ref/heads/delivery')['object']['sha']==t,'delivery tip')
    fresh()
    files=read_stage(get,t)
    s=files[PATHS[2]][:40].decode()
    check(package(files,s,v)==d,'bad delivery')
    if mode=='build':
        with open('artifact.tar','xb') as f:
            f.write(make_tar(files))
        return
    check(mode=='deploy','mode')
    y=int(env['UPLOAD'])
    def validate():
        art=get(f'/actions/runs/{run}/artifacts?per_page=100')
        check(art['total_count']==1,'upload count')
        item=single(art['artifacts'])
        check(verify_upload(get,item['id'],y,run,'github-pages',env['DIGEST'],s,v)==files,'public files')
    validate()
    key=context(nonce,t,head,run,k,y,d)
    statuses=lambda:get('/commits/'+t+'/statuses?per_page=100')
    print('Waiting for the independent reader',flush=True)
    for _ in range(90):
        rows=statuses()
        if rows:
            break
        time.sleep(3)
    check(len(rows)==1,'grant count')
    validate_status(rows,key,time.time())
    validate()
    fresh()
    # Obtain a fresh runner OIDC token without printing its value.
    url=env['ACTIONS_ID_TOKEN_REQUEST_URL']
    check(url.startswith('https://') and urlparse(url).hostname.endswith('.actions.githubusercontent.com'),'issuer')
    req=request.Request(url,headers={'Authorization':'bearer '+env['ACTIONS_ID_TOKEN_REQUEST_TOKEN']})
    with request.build_opener(NoRedirect).open(req,timeout=10) as response:
        oidc=json.load(response)['value']
    current=statuses()
    check(len(current)==1,'grant changed')
    validate_status(current,key,time.time())
    fresh()
    print('PILOT_INTENT',run,t,y,flush=True)
    result=send_once(y,y,t,oidc,get)
    del oidc
    deployment=str(result['id'])
    check(re.fullmatch('[a-zA-Z0-9_-]+',deployment),'deployment ID')
    path='/pages/deployments/'+deployment
    check(result['status_url']=='https://api.github.com/repos/'+REPO+path,'status URL')
    # This durable record precedes notification. B discards the original response.
    print('PILOT_ACCEPTED',run,y,deployment,flush=True)
    if v=='B':
        del result
    for _ in range(120):
        status=get(path)['status']
        if status=='succeed':
            print('PILOT_FINISHED',deployment,flush=True)
            return
        check(status in ('deployment_queued','deployment_in_progress','queued','in_progress','pending','updating','syncing','waiting','building'),'terminal status')
        time.sleep(5)
    raise ValueError('timeout')
if __name__=='__main__':
    import sys
    try:
        invoke(sys.argv[1])
    except Exception as exc:
        # Never echo HTTP responses, signed URLs or tokens.
        print('Stopped safely',type(exc).__name__,exc if type(exc)==ValueError and len(str(exc))<40 else '')
        sys.exit(1)
