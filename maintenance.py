"""Offline backup/verify for the SQLite release. Stop every writer first."""
import argparse, hashlib, json, os, shutil, sqlite3, tempfile, zipfile, re
from pathlib import Path

def check(root):
    db=root/'rukn.sqlite3'
    if not db.is_file():raise ValueError('Missing database')
    with sqlite3.connect(db.as_uri()+'?mode=ro',uri=True) as c:
        if c.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]:raise ValueError('SQLite integrity failure')
        if c.execute('PRAGMA foreign_key_check').fetchone():raise ValueError('Broken foreign key')
        row=c.execute('SELECT body FROM app_state WHERE id=1').fetchone()
        state=json.loads(row[0]) if row else {'orders':[]}
        ids=set()
        for order in state.get('orders',[]):
            fid=order.get('attachmentId')
            if fid:
                if not re.fullmatch('[a-f0-9]{32}',fid) or not (root/'private_uploads'/fid).is_file():raise ValueError('Missing or invalid attachment reference')
                ids.add(fid)
        return {'orders':len(state.get('orders',[])),'referenced_files':len(ids)},ids

def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()

def backup(root,dest):
    root=root.resolve();dest=dest.resolve()
    if dest.exists() or dest.is_relative_to(root):raise ValueError('Backup must be new and outside source directory')
    with tempfile.TemporaryDirectory() as tmp:
        tmp=Path(tmp);(tmp/'private_uploads').mkdir()
        with sqlite3.connect((root/'rukn.sqlite3').as_uri()+'?mode=ro',uri=True) as src,sqlite3.connect(tmp/'rukn.sqlite3') as dst:src.backup(dst)
        # Source is stopped; copy exactly the referenced immutable files, never secrets or logs.
        with sqlite3.connect(tmp/'rukn.sqlite3') as c:
            row=c.execute('SELECT body FROM app_state WHERE id=1').fetchone();state=json.loads(row[0]) if row else {'orders':[]}
        for o in state.get('orders',[]):
            fid=o.get('attachmentId')
            if fid:
                if not re.fullmatch('[a-f0-9]{32}',fid):raise ValueError('Invalid attachment ID')
                f=root/'private_uploads'/fid
                if f.is_symlink() or not f.is_file():raise ValueError('Missing or unsafe attachment')
                shutil.copyfile(f,tmp/'private_uploads'/fid)
        info,_=check(tmp)
        files=[tmp/'rukn.sqlite3',*sorted((tmp/'private_uploads').iterdir())]
        manifest={'format':1,'files':{str(p.relative_to(tmp)):digest(p) for p in files},'counts':info}
        fd=os.open(dest,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        try:
            with os.fdopen(fd,'wb') as raw,zipfile.ZipFile(raw,'w',zipfile.ZIP_DEFLATED) as z:
                for p in files:z.write(p,str(p.relative_to(tmp)))
                z.writestr('manifest.json',json.dumps(manifest))
        except Exception:dest.unlink(missing_ok=True);raise
    return info

def restore(archive,dest):
    dest=dest.resolve()
    if dest.exists():raise ValueError('Restore destination must not exist; never overwrite live data')
    dest.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        stage=Path(tmp)/'restored';stage.mkdir(mode=0o700);(stage/'private_uploads').mkdir(mode=0o700)
        with zipfile.ZipFile(archive) as z:
            names=z.namelist()
            if len(names)!=len(set(names)) or 'manifest.json' not in names or 'rukn.sqlite3' not in names:raise ValueError('Invalid backup members')
            if any(n not in ('manifest.json','rukn.sqlite3') and not re.fullmatch('private_uploads/[a-f0-9]{32}',n) for n in names):raise ValueError('Unsafe archive path')
            if z.getinfo('manifest.json').file_size>10_000_000:raise ValueError('Manifest too large')
            m=json.loads(z.read('manifest.json'))
            if m.get('format')!=1 or set(m['files'])!=set(names)-{'manifest.json'}:raise ValueError('Invalid manifest')
            for name,sha in m['files'].items():
                p=stage/name
                with z.open(name) as src,p.open('xb') as out:shutil.copyfileobj(src,out)
                p.chmod(0o600)
                if digest(p)!=sha:raise ValueError('Checksum mismatch')
        info,_=check(stage)
        if info!=m['counts']:raise ValueError('Count mismatch')
        # Revoke server-side sessions in a restored copy. Rotate SESSION_SECRET before serving it.
        with sqlite3.connect(stage/'rukn.sqlite3') as c:
            for table in ('team_sessions','customer_sessions','rate_hits'):c.execute('DELETE FROM '+table)
        if dest.exists():raise ValueError('Destination exists')
        stage.rename(dest)
    return info

if __name__=='__main__':
    p=argparse.ArgumentParser(description='Offline sensitive data backup; encrypt archive externally before transfer.')
    sub=p.add_subparsers(dest='cmd',required=True)
    for name in ('backup','restore'):
        q=sub.add_parser(name);q.add_argument('source',type=Path);q.add_argument('destination',type=Path);q.add_argument('--offline-confirmed',action='store_true',required=True)
    a=p.parse_args();print(json.dumps((backup if a.cmd=='backup' else restore)(a.source,a.destination)))
