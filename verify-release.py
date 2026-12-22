"""Independent offline verification. Requires Git, GnuPG 2 and Python 3.9+.
Run a reviewed copy from a trusted folder. Pass a clone and a full commit ID.
The verifier reads Git objects directly. No checkout, card or network required.
"""
import hashlib, subprocess as sp, os, re, sys, tempfile, shutil
from pathlib import Path

ROOT='98A1FD328BFFCD3B8F4E33A9F5D1E1C5B60F842B'
SUB='72847CA0BFBC0BC5C8A0C3DB54B69557FCC7FA4D'
LIST='SHA256SUMS.txt'
PUB='EndsOculus-PublicKey.asc'

def need(value,message):
    if not value:raise ValueError(message)

def check(repo,rev):
    need(re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}',rev),'Pass a full lowercase Git ID')
    git=shutil.which('git')
    gpg=shutil.which('gpg')
    need(git and gpg,'Git or GnuPG missing')
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(('GIT_','GPG_','GNUPG'))}
    env.update(GIT_NO_REPLACE_OBJECTS='1', GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0')
    def run(cmd,b=None,status=False):
        result=sp.run(cmd,input=b,env=env,capture_output=True,timeout=90)
        need(result.returncode==0,'Command failed: '+Path(cmd[0]).name+' '+cmd[-1][:100])
        return result.stderr if status else result.stdout
    def gitcmd(*args,status=False):
        return run([git,'-C',str(repo),*args],status=status)
    def blob(name):
        return gitcmd('cat-file','blob',rev+':'+name)
    def valid(out):
        events=[x.split()[1:] for x in out.decode('utf8','replace').splitlines() if x.startswith('[GNUPG:] ')]
        hits=[e for e in events if e and e[0]=='VALIDSIG']
        need(len(hits)==1 and len(hits[0])>=11 and hits[0][1]==SUB and hits[0][-1]==ROOT,'Unexpected signer')
        need(not any(e[0] in 'BADSIG ERRSIG NO_PUBKEY EXPKEYSIG EXPSIG REVKEYSIG KEYREVOKED KEYEXPIRED SIGEXPIRED'.split() for e in events if e),'Invalid signature status')
    need(gitcmd('cat-file','-t',rev)==b'commit\n','Expected commit')
    with tempfile.TemporaryDirectory(prefix='eo-check-') as d:
        env['GNUPGHOME']=d
        g=[gpg,'--no-options','--batch','--no-autostart','--no-auto-key-retrieve']
        key=blob(PUB)
        need(b'PRIVATE KEY' not in key and key.startswith(b'-----BEGIN PGP PUBLIC KEY BLOCK-----'),'Expected public key')
        run(g+['--output',str(Path(d)/'pubring.gpg'),'--dearmor'],key)
        valid(gitcmd('-c','gpg.format=openpgp','-c','gpg.openpgp.program='+gpg.replace(chr(92),'/'),'verify-commit','--raw',rev,status=True))
        print('OK Git',rev)
        def verify(n):
            p=Path(d)/'proof.asc'
            p.write_bytes(blob(n+'.asc'))
            data=blob(n)
            valid(run(g+['--status-fd=1','--verify',str(p),'-'],data))
            print('OK OpenPGP',n,SUB)
            return data
        raw=verify(LIST)
        verify('Identity.txt')
        rows={}
        for l in raw.decode('ascii').splitlines():
            h,n=l.split('  ',1)
            need(re.fullmatch('[a-f0-9]{64}',h) and n not in rows and n not in (LIST,LIST+'.asc') and re.fullmatch('[A-Za-z0-9._/-]+',n) and not set(n.split('/')).intersection({'','.','..'}),'Invalid row')
            rows[n]=h
        need(raw==''.join(rows[n]+'  '+n+'\n' for n in sorted(rows)).encode(),'Noncanonical manifest')
        tree=set()
        for l in gitcmd('ls-tree','-r','-z',rev).split(b'\0')[:-1]:
            meta,n=l.split(b'\t')
            need(meta.split()[0] in (b'100644',b'100755') and meta.split()[1]==b'blob','Unexpected entry')
            tree.add(n.decode('ascii'))
        need(tree==set(rows)|{LIST,LIST+'.asc'},'File list mismatch')
        for n,h in rows.items():
            need(hashlib.sha256(blob(n)).hexdigest()==h,'Digest mismatch: '+n)
        print('OK SHA-256',len(rows),'/',len(rows),'Git files')
if __name__=='__main__':
    if len(sys.argv)!=3:raise SystemExit('python verify-release.py REPOSITORY FULL_COMMIT_ID')
    try:check(Path(sys.argv[1]).resolve(),sys.argv[2])
    except Exception as e:raise SystemExit('STOP: '+str(e))
