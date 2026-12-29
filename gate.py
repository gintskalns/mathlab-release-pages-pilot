"""Static pilot contract. Fail closed. Never execute a payload or extract an archive."""
import hashlib, io, json, os, re, tarfile, zipfile
import urllib.request as request
from pathlib import Path
from urllib.parse import urlparse
from collections import Counter

PATHS = ('index.html','matricu-darbnica/index.html','revision.txt')
ALLOWED = {
 'A': ('bb71fc00774b79eadf7119348e78de76b024b1fe5c92967003797a0ac272bb92',
       '7428cebb857ef8ac39ef93f04b3b67ba5afbb2fe2a7f4242355410b8d877b4de'),
 'B': ('9c47ceacd996a16b5fb827c65c8f42317732396f8a54df3b7d006c1744fec781',
       'deb167794b33675699ec0b09abad5717f7ff93c77be999a66d32a55a793a7a45')}
LABELS = {'A': ('Blue 17','Grid 23'), 'B': ('Green 41','Grid 59')}
CSP = b"""<meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'">"""
def check(ok,reason):
    if not ok:
        raise ValueError(reason)
def sha(b):
    return hashlib.sha256(b).hexdigest()
def single(values):
    seq=list(values)
    check(len(seq)==1,'missing or ambiguous')
    return seq[0]
def verify_html(files,v):
    check(v in ALLOWED,'fixture')
    for i,(name,href) in enumerate(zip(PATHS,('matricu-darbnica/','../'))):
        data=files[name]
        check(data.count(CSP)==1 and data.count(b'Content-Security-Policy')==1,'CSP')
        check(data.count(('<h1>'+LABELS[v][i]+'</h1>').encode())==1,'lesson')
        check(data.count(('<a href="'+href+'">'+LABELS[v][1-i]+'</a>').encode())==1,'navigation')
        check(sha(data)==ALLOWED[v][i],'HTML bytes')
def package(files,s,v):
    check(set(files)==set(PATHS) and sum(map(len,files.values()))<=4000000,'file set')
    check(re.fullmatch('[a-f0-9]{40}',s) and files[PATHS[2]]==(s+'\n').encode(),'revision')
    verify_html(files,v)
    return sha(b''.join(k.encode()+b'\0'+files[k]+b'\0' for k in PATHS))
def local(root):
    check(not root.is_symlink(),'link')
    paths=list(root.rglob('*'))
    check(all(not p.is_symlink() and (p.is_file() or p==root/'matricu-darbnica') for p in paths),'tree')
    return {p.relative_to(root).as_posix():p.read_bytes() for p in paths if p.is_file()}
def make_tar(files):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as out:
        for name in PATHS:
            item=tarfile.TarInfo(name)
            item.size=len(files[name])
            out.addfile(item,io.BytesIO(files[name]))
    return stream.getvalue()
def inspect_zip(raw,s,v):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        a=single(z.infolist())
        check(a.filename=='artifact.tar' and a.file_size<=4050000 and (a.external_attr>>16)&0o170000 in (0,0o100000),'wrapper')
        body=z.read(a)
    out={}
    with tarfile.open(fileobj=io.BytesIO(body),mode='r:') as tf:
        for item in tf:
            check(item.name in PATHS and item.name not in out and item.type==tarfile.REGTYPE and 0<item.size<=4000000,'member')
            out[item.name]=tf.extractfile(item).read()
    package(out,s,v)
    check(make_tar(out)==body,'noncanonical tar')
    return out

# Requests are restricted to the specified target. Follow signed download redirects without credentials.
class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self,*args):
        return None
def api(repo,token,path,body=None,binary=False):
    check(re.fullmatch('gintskalns/mathlab-release-(source|pages)-pilot',repo) and path.startswith('/'),'target')
    req=request.Request('https://api.github.com/repos/'+repo+path,
        headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','Content-Type':'application/json'},
        data=None if body is None else json.dumps(body).encode())
    opener=request.build_opener(NoRedirect)
    try:
        stream=opener.open(req,timeout=22)
    except request.HTTPError as error:
        check(error.code==302 and binary,'API status '+str(error.code))
        loc=error.headers['Location']
        host=urlparse(loc).hostname or ''
        check(loc.startswith('https://') and host.endswith(('.blob.core.windows.net','.actions.githubusercontent.com','.githubusercontent.com','.github.com')),'download host')
        stream=opener.open(loc,timeout=30)
    with stream:
        raw=stream.read(10000001)
    check(len(raw)<=10000000,'size cap')
    return raw if binary else (json.loads(raw) if raw else {})
def verify_upload(get,ident,bound,run,name,digest,s,v):
    check(ident==bound and type(ident)==int and ident>0,'wrong artifact')
    meta=get('/actions/artifacts/'+str(ident))
    check(meta['id']==ident and meta['name']==name and not meta['expired'] and meta['workflow_run']['id']==run,'artifact owner')
    check(meta['digest']=='sha256:'+digest and 0<meta['size_in_bytes']<=4300000,'artifact digest')
    raw=get('/actions/artifacts/'+str(ident)+'/zip',binary=True)
    check(sha(raw)==digest,'download digest')
    return inspect_zip(raw,s,v)
def context(nonce,t,head,run,k,y,digest):
    return 'pilot/'+sha(('|'.join(map(str,(nonce,t,head,run,k,y,digest,'normal')))).encode())
def validate_status(statuses,key,now):
    from datetime import datetime
    st=single(x for x in statuses if x['context']==key)
    age=now-datetime.fromisoformat(st['created_at'].replace('Z','+00:00')).timestamp()
    check(st['state']=='success' and st['creator']['id']==265614027 and 0<=age<=60,'grant')
def send_once(checked,requested,t,oidc,post):
    check(type(checked)==int and checked>0 and requested==checked and oidc,'deployment identity')
    return post('/pages/deployments',{'artifact_id':checked,'pages_build_version':t,'environment':'github-pages','oidc_token':oidc})
