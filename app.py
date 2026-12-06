"""AegisVault: local-first secure document vault for an isolated student lab."""
from __future__ import annotations

import hashlib
import hmac
import base64
import binascii
import io
import json
import os
import re
import secrets
import socket
import struct
import shutil
import sqlite3
import tempfile
import time
import zipfile
import urllib.error
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from fastapi import Body, Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware
from migrations import apply_migrations

ROOT = Path(__file__).resolve().parent
STARTED_AT=time.time()
DATA = Path(os.getenv("AEGIS_DATA_DIR", str(ROOT / "data"))).resolve()
OBJECTS, QUARANTINE, BACKUPS = DATA / "objects", DATA / "quarantine", DATA / "backups"
for directory in (OBJECTS, QUARANTINE, BACKUPS): directory.mkdir(parents=True, exist_ok=True)
DB = DATA / "aegis.sqlite3"
MAX_BYTES = 10 * 1024 * 1024
ALLOWED_EXT = {".pdf", ".txt", ".md", ".png", ".jpg", ".jpeg", ".csv", ".docx"}
CLASSIFICATIONS = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}
PH = PasswordHasher()

def _fernet() -> MultiFernet:
    ring_path=DATA/'.keyring.json'
    if ring_path.exists():
        try: keys=json.loads(ring_path.read_text(encoding='utf-8'))['keys']
        except Exception as exc: raise RuntimeError('Encryption keyring is unreadable') from exc
        if not keys: raise RuntimeError('Encryption keyring has no active key')
        return MultiFernet([Fernet(k.encode()) for k in keys])
    key = os.getenv("AEGIS_SECRET")
    if not key:
        key_path = DATA / ".key"
        if not key_path.exists(): key_path.write_bytes(Fernet.generate_key())
        try: os.chmod(key_path, 0o600)
        except OSError: pass
        key = key_path.read_text().strip()
    try: return MultiFernet([Fernet(key.encode())])
    except Exception as exc: raise RuntimeError("AEGIS_SECRET must be a valid Fernet key") from exc

def seal_object(data:bytes)->tuple[bytes,str]:
    data_key=Fernet.generate_key(); ciphertext=Fernet(data_key).encrypt(data)
    return ciphertext,_fernet().encrypt(data_key).decode()

def open_object(ciphertext:bytes,wrapped_key:str|None)->bytes:
    if not wrapped_key: return _fernet().decrypt(ciphertext)  # legacy objects before envelope-key migration
    data_key=_fernet().decrypt(wrapped_key.encode())
    return Fernet(data_key).decrypt(ciphertext)

def now() -> str: return datetime.now(timezone.utc).isoformat()

@contextmanager
def db():
    conn = sqlite3.connect(DB, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=15000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback(); raise
    finally: conn.close()

def init_db():
    with db() as c:
        c.execute('PRAGMA journal_mode=WAL')
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', active INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS documents(id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), name TEXT NOT NULL, media_type TEXT NOT NULL, size INTEGER NOT NULL, classification TEXT NOT NULL, status TEXT NOT NULL, object_path TEXT NOT NULL, sha256 TEXT NOT NULL, created TEXT NOT NULL, retention_until TEXT, version INTEGER NOT NULL DEFAULT 1, deleted INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS versions(id INTEGER PRIMARY KEY AUTOINCREMENT, document_id TEXT NOT NULL REFERENCES documents(id), version INTEGER NOT NULL, object_path TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL, created TEXT NOT NULL, actor TEXT NOT NULL, UNIQUE(document_id,version));
        CREATE TABLE IF NOT EXISTS shares(id TEXT PRIMARY KEY, document_id TEXT NOT NULL REFERENCES documents(id), owner_id INTEGER NOT NULL REFERENCES users(id), recipient TEXT, token_hash TEXT, permissions TEXT NOT NULL, expires REAL NOT NULL, max_downloads INTEGER, downloads INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, resource TEXT, outcome TEXT NOT NULL, detail TEXT NOT NULL, previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT NOT NULL, kind TEXT NOT NULL, actor TEXT NOT NULL, detail TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open');
        CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, alert_id INTEGER REFERENCES alerts(id), actor TEXT NOT NULL, actions TEXT NOT NULL, created TEXT NOT NULL, status TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS dlp_patterns(id INTEGER PRIMARY KEY, name TEXT NOT NULL, pattern TEXT NOT NULL, severity TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS revoked_sessions(token TEXT PRIMARY KEY, revoked TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS mfa(user_id INTEGER PRIMARY KEY REFERENCES users(id), secret_enc TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS recovery_codes(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id), code_hash TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS login_limits(bucket TEXT PRIMARY KEY, failures INTEGER NOT NULL, window_start REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, applied TEXT NOT NULL);
        ''')
        if not c.execute('SELECT 1 FROM users LIMIT 1').fetchone():
            password=os.getenv('AEGIS_ADMIN_PASSWORD','AegisDemo!ChangeMe2026')
            c.execute('INSERT INTO users(username,password_hash,role,created) VALUES(?,?,?,?)',('admin',PH.hash(password),'admin',now()))
        if not c.execute('SELECT 1 FROM dlp_patterns LIMIT 1').fetchone():
            c.executemany('INSERT INTO dlp_patterns(name,pattern,severity) VALUES(?,?,?)',[
                ('Synthetic email','[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}','medium'),
                ('Synthetic card-like number','(?<!\\d)(?:\\d[ -]?){13,19}(?!\\d)','high'),
                ('API-key-shaped string','(?i)(?:api[_-]?key|secret|token)\\s*[:=]\\s*[A-Za-z0-9_./+-]{12,}','high')])
        c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('policy_version','1')")
        c.execute('INSERT OR IGNORE INTO schema_migrations(version,applied) VALUES(1,?)',(now(),))
        apply_migrations(c)

init_db()
app=FastAPI(title='AegisVault',version='1.0.0',description='Local-first zero-trust document security lab')
app.add_middleware(SessionMiddleware,secret_key=hashlib.sha256(_fernet()._signing_key if hasattr(_fernet(),'_signing_key') else os.getenv('AEGIS_SECRET','').encode() or (DATA/'.key').read_bytes()).hexdigest(),max_age=int(os.getenv('AEGIS_SESSION_HOURS','8'))*3600,same_site='strict',https_only=os.getenv('AEGIS_HTTPS_ONLY','0')=='1')
app.mount('/static',StaticFiles(directory=ROOT/'static'),name='static')

def audit(actor:str,action:str,resource:str|None,outcome:str='success',detail:dict|None=None):
    detail=json.dumps(detail or {},sort_keys=True,separators=(',',':'))
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        prev=c.execute('SELECT event_hash FROM events ORDER BY id DESC LIMIT 1').fetchone()
        previous=prev['event_hash'] if prev else '0'*64
        stamp=now(); body='|'.join((stamp,actor,action,resource or '',outcome,detail,previous))
        digest=hashlib.sha256(body.encode()).hexdigest()
        c.execute('INSERT INTO events(timestamp,actor,action,resource,outcome,detail,previous_hash,event_hash) VALUES(?,?,?,?,?,?,?,?)',(stamp,actor,action,resource,outcome,detail,previous,digest))

def alert(actor:str,kind:str,detail:str):
    with db() as c: c.execute('INSERT INTO alerts(created,kind,actor,detail) VALUES(?,?,?,?)',(now(),kind,actor,detail[:500]))

def user(request:Request,admin:bool=False):
    uid=request.session.get('uid')
    if not uid: raise HTTPException(401,'Sign in required')
    with db() as c: u=c.execute('SELECT * FROM users WHERE id=?',(uid,)).fetchone()
    if not u or not u['active']: request.session.clear(); raise HTTPException(401,'Account unavailable')
    if admin and u['role']!='admin': raise HTTPException(403,'Administrator role required')
    return u

def need_user(request:Request): return user(request)
def need_admin(request:Request): return user(request,True)

def policy(u,doc,action:str,share=None):
    if not u['active'] or doc['deleted'] or doc['status']!='ready': return False,'account or document unavailable'
    if u['role']=='admin': return True,'administrator'
    if doc['owner_id']==u['id']: return True,'owner'
    if share:
        if share['revoked'] or share['expires']<time.time(): return False,'share expired or revoked'
        if share['recipient'] and share['recipient']!=u['username']: return False,'share is for another user'
        if action not in json.loads(share['permissions']): return False,'action not granted by share'
        return True,'active share'
    return False,'no applicable grant'

def get_doc(doc_id):
    with db() as c: d=c.execute('SELECT * FROM documents WHERE id=?',(doc_id,)).fetchone()
    if not d: raise HTTPException(404,'Document not found')
    return d

def dlp_scan(data:bytes):
    text=data.decode('utf-8','ignore')[:2_000_000]
    findings=[]
    with db() as c: patterns=c.execute('SELECT name,pattern,severity FROM dlp_patterns').fetchall()
    for p in patterns:
        if re.search(p['pattern'],text): findings.append({'rule':p['name'],'severity':p['severity']})
    return findings

def totp(secret:str,at:int|None=None)->str:
    counter=int((at if at is not None else time.time())//30)
    key=base64.b32decode(secret+'='*((8-len(secret)%8)%8),casefold=True)
    digest=hmac.new(key,struct.pack('>Q',counter),hashlib.sha1).digest(); offset=digest[-1]&15
    value=(struct.unpack('>I',digest[offset:offset+4])[0]&0x7fffffff)%1_000_000
    return f'{value:06d}'

def valid_totp(secret:str,code:str)->bool:
    if not re.fullmatch(r'\d{6}',code or ''): return False
    current=int(time.time())
    return any(hmac.compare_digest(totp(secret,current+shift),code) for shift in (-30,0,30))

def malware_scan(data:bytes):
    host=os.getenv('AEGIS_CLAMD_HOST'); port=int(os.getenv('AEGIS_CLAMD_PORT','3310'))
    if host:
        try:
            with socket.create_connection((host,port),timeout=5) as s:
                s.settimeout(30); s.sendall(b'zINSTREAM\0')
                for offset in range(0,len(data),65536):
                    chunk=data[offset:offset+65536]; s.sendall(struct.pack('!I',len(chunk))+chunk)
                s.sendall(struct.pack('!I',0)); response=b''
                while not response.endswith(b'\0') and len(response)<4096:
                    part=s.recv(1024)
                    if not part: break
                    response+=part
            answer=response.decode(errors='replace').rstrip('\0').strip()
            if ' FOUND' in answer: return False,answer.strip()
            if ' OK' in answer: return True,'clamav clean'
            return False,'scanner returned an unexpected result'
        except OSError as exc:
            if os.getenv('AEGIS_CLAMAV_REQUIRED','0')=='1': raise HTTPException(503,'Required malware scanner is unavailable') from exc
    elif os.getenv('AEGIS_CLAMAV_REQUIRED','0')=='1':
        raise HTTPException(503,'Required malware scanner is not configured')
    # Development fallback detects the standard harmless EICAR antivirus test string only.
    eicar=b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    return (False,'EICAR test signature') if eicar in data else (True,'development signature check only')

def sniff(data:bytes,ext:str):
    if ext in {'.txt','.md','.csv'}: return 'text/plain' if b'\x00' not in data[:8192] else None
    if ext=='.pdf' and data.startswith(b'%PDF-'): return 'application/pdf'
    if ext=='.png' and data.startswith(b'\x89PNG\r\n\x1a\n'): return 'image/png'
    if ext in {'.jpg','.jpeg'} and data.startswith(b'\xff\xd8\xff'): return 'image/jpeg'
    if ext=='.docx':
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z: return 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' if '[Content_Types].xml' in z.namelist() and 'word/document.xml' in z.namelist() else None
        except zipfile.BadZipFile: return None
    return None

@app.get('/',response_class=HTMLResponse)
def index(): return (ROOT/'static'/'index.html').read_text(encoding='utf-8')

@app.get('/api/health')
def health(): return {'status':'ok','service':'AegisVault','version':app.version}

@app.post('/api/login')
async def login(request:Request,username:str=Form(...),password:str=Form(...),totp_code:str=Form(''),recovery_code:str=Form('')):
    bucket=hashlib.sha256((username.strip().casefold()+'|'+(request.client.host if request.client else 'unknown')).encode()).hexdigest()
    with db() as c: limit=c.execute('SELECT * FROM login_limits WHERE bucket=?',(bucket,)).fetchone()
    if limit and limit['failures']>=5 and time.time()-limit['window_start']<900: raise HTTPException(429,'Too many failed sign-in attempts; try again later')
    with db() as c: u=c.execute('SELECT * FROM users WHERE username=?',(username.strip(),)).fetchone()
    try: valid=bool(u and PH.verify(u['password_hash'],password))
    except (VerifyMismatchError,Exception): valid=False
    with db() as c: mfa_row=c.execute('SELECT * FROM mfa WHERE user_id=? AND enabled=1',(u['id'],)).fetchone() if u else None
    if valid and mfa_row:
        secret=_fernet().decrypt(mfa_row['secret_enc'].encode()).decode()
        valid=valid_totp(secret,totp_code)
        if not valid and recovery_code:
            code_hash=hashlib.sha256(recovery_code.strip().encode()).hexdigest()
            with db() as c:
                row=c.execute('SELECT id FROM recovery_codes WHERE user_id=? AND code_hash=? AND used=0',(u['id'],code_hash)).fetchone()
                if row:
                    c.execute('UPDATE recovery_codes SET used=1 WHERE id=?',(row['id'],)); valid=True
    if not valid or not u['active']:
        with db() as c:
            if limit and time.time()-limit['window_start']<900: c.execute('UPDATE login_limits SET failures=failures+1 WHERE bucket=?',(bucket,))
            else: c.execute('INSERT INTO login_limits(bucket,failures,window_start) VALUES(?,1,?) ON CONFLICT(bucket) DO UPDATE SET failures=1,window_start=excluded.window_start',(bucket,time.time()))
        audit(username.strip() or 'anonymous','login',None,'denied'); alert(username.strip() or 'anonymous','failed_login','Invalid or inactive account login attempt')
        raise HTTPException(401,'Invalid username or password')
    with db() as c: c.execute('DELETE FROM login_limits WHERE bucket=?',(bucket,))
    request.session.clear(); request.session['uid']=u['id']; request.session['csrf']=secrets.token_urlsafe(24)
    audit(u['username'],'login',None)
    return {'username':u['username'],'role':u['role'],'csrf':request.session['csrf']}

@app.post('/api/me/mfa/setup')
def mfa_setup(request:Request,u=Depends(need_user)):
    csrf(request)
    with db() as c: existing=c.execute('SELECT enabled FROM mfa WHERE user_id=?',(u['id'],)).fetchone()
    if existing and existing['enabled']: raise HTTPException(409,'MFA is already enabled; verify password and authenticator code to disable it first')
    secret=base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')
    with db() as c: c.execute('INSERT INTO mfa(user_id,secret_enc,enabled,created) VALUES(?,?,0,?) ON CONFLICT(user_id) DO UPDATE SET secret_enc=excluded.secret_enc,enabled=0,created=excluded.created',(u['id'],_fernet().encrypt(secret.encode()).decode(),now()))
    audit(u['username'],'mfa_setup_start',None)
    uri=f'otpauth://totp/AegisVault:{quote(u["username"])}?secret={secret}&issuer=AegisVault&algorithm=SHA1&digits=6&period=30'
    return {'secret':secret,'otpauth_uri':uri,'instructions':'Add this secret to an authenticator, then confirm with the current six-digit code. The secret is only displayed once.'}

@app.post('/api/me/mfa/enable')
def mfa_enable(request:Request,code:str=Form(...),u=Depends(need_user)):
    csrf(request)
    with db() as c: row=c.execute('SELECT * FROM mfa WHERE user_id=?',(u['id'],)).fetchone()
    if not row or row['enabled']: raise HTTPException(409,'Start MFA setup before enabling it')
    secret=_fernet().decrypt(row['secret_enc'].encode()).decode()
    if not valid_totp(secret,code): raise HTTPException(422,'Authenticator code is invalid')
    codes=[secrets.token_urlsafe(10) for _ in range(10)]
    with db() as c:
        c.execute('UPDATE mfa SET enabled=1 WHERE user_id=?',(u['id'],))
        c.execute('DELETE FROM recovery_codes WHERE user_id=?',(u['id'],))
        c.executemany('INSERT INTO recovery_codes(user_id,code_hash,created) VALUES(?,?,?)',[(u['id'],hashlib.sha256(x.encode()).hexdigest(),now()) for x in codes])
    audit(u['username'],'mfa_enabled',None); return {'enabled':True,'recovery_codes':codes,'note':'Store these recovery codes offline. Each code works once and will not be shown again.'}

@app.post('/api/me/mfa/disable')
def mfa_disable(request:Request,password:str=Form(...),code:str=Form(...),u=Depends(need_user)):
    csrf(request)
    if not PH.verify(u['password_hash'],password): raise HTTPException(403,'Password verification failed')
    with db() as c: row=c.execute('SELECT * FROM mfa WHERE user_id=? AND enabled=1',(u['id'],)).fetchone()
    if not row: raise HTTPException(409,'MFA is not enabled')
    if not valid_totp(_fernet().decrypt(row['secret_enc'].encode()).decode(),code): raise HTTPException(422,'Authenticator code is invalid')
    with db() as c: c.execute('DELETE FROM mfa WHERE user_id=?',(u['id'],))
    audit(u['username'],'mfa_disabled',None); return {'enabled':False}

@app.post('/api/logout')
def logout(request:Request,u=Depends(need_user)):
    audit(u['username'],'logout',None); request.session.clear(); return {'ok':True}

@app.get('/api/me')
def me(request:Request,u=Depends(need_user)):
    with db() as c: row=c.execute('SELECT enabled FROM mfa WHERE user_id=?',(u['id'],)).fetchone()
    return {'username':u['username'],'role':u['role'],'csrf':request.session.get('csrf'),'mfa_enabled':bool(row and row['enabled'])}

def csrf(request:Request):
    expected=request.session.get('csrf'); supplied=request.headers.get('x-csrf-token')
    if not expected or not supplied or not hmac.compare_digest(expected,supplied): raise HTTPException(403,'CSRF check failed')

@app.get('/api/documents')
def documents(request:Request,u=Depends(need_user)):
    with db() as c:
        docs=c.execute('SELECT * FROM documents WHERE deleted=0 ORDER BY created DESC').fetchall()
        shares=c.execute('SELECT * FROM shares WHERE revoked=0 AND expires>?',(time.time(),)).fetchall()
        redacted={r['derivative_document_id']:r['source_document_id'] for r in c.execute('SELECT source_document_id,derivative_document_id FROM redactions').fetchall()}
    out=[]
    for d in docs:
        applicable=next((s for s in shares if s['document_id']==d['id'] and (s['owner_id']==u['id'] or s['recipient']==u['username'])),None)
        ok,reason=policy(u,d,'view',applicable)
        if ok: out.append({'id':d['id'],'name':d['name'],'size':d['size'],'classification':d['classification'],'status':d['status'],'created':d['created'],'version':d['version'],'owner':d['owner_id']==u['id'],'encryption_mode':d['encryption_mode'],'redacted_copy':d['id'] in redacted,'source_document_id':redacted.get(d['id']),'policy_reason':reason})
    return {'documents':out}

def redactor_request(path:str,raw:bytes,filename:str,fields:dict|None=None):
    base=os.getenv('AEGIS_REDACTOR_URL','http://redactor:8090').rstrip('/')
    boundary='----AegisVault'+secrets.token_hex(16)
    chunks=[]
    for name,value in (fields or {}).items():
        chunks.extend([f'--{boundary}\r\n'.encode(),f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode(),str(value).encode(),b'\r\n'])
    safe_name=Path(filename).name.replace('"','')[:180]
    chunks.extend([f'--{boundary}\r\n'.encode(),f'Content-Disposition: form-data; name="file"; filename="{safe_name}"\r\n'.encode(),b'Content-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document\r\n\r\n',raw,b'\r\n',f'--{boundary}--\r\n'.encode()])
    request=urllib.request.Request(base+path,data=b''.join(chunks),headers={'Content-Type':f'multipart/form-data; boundary={boundary}','Accept':'application/json, application/vnd.openxmlformats-officedocument.wordprocessingml.document'},method='POST')
    try:
        with urllib.request.urlopen(request,timeout=180) as response:
            body=response.read(22*1024*1024)
            if len(body)>22*1024*1024: raise HTTPException(502,'Redaction service response exceeded the limit')
            return response.status,dict(response.headers),body
    except urllib.error.HTTPError as exc:
        try: message=json.loads(exc.read(8192)).get('detail','Redaction service rejected the request')
        except Exception: message='Redaction service rejected the request'
        raise HTTPException(exc.code if 400<=exc.code<500 else 502,str(message)[:300]) from exc
    except (urllib.error.URLError,TimeoutError,OSError) as exc:
        raise HTTPException(503,'The private PII redaction service is unavailable') from exc

def _source_for_redaction(request:Request,docid:str,u):
    csrf(request)
    d=get_doc(docid)
    if d['owner_id']!=u['id'] and u['role']!='admin': raise HTTPException(403,'Only the document owner or an administrator may redact it')
    if d['encryption_mode']=='client': raise HTTPException(409,'Client-encrypted documents cannot be inspected by the server')
    if Path(d['name']).suffix.lower()!='.docx': raise HTTPException(415,'PII redaction currently supports DOCX documents')
    if d['status']!='ready' or d['deleted']: raise HTTPException(404,'Document is unavailable')
    try:
        encrypted=Path(d['object_path']).read_bytes(); raw=open_object(encrypted,d['wrapped_key'])
    except (InvalidToken,OSError) as exc:
        alert(u['username'],'integrity_failure',f'Redaction source integrity failed: {docid}')
        raise HTTPException(500,'Stored document failed integrity verification') from exc
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),d['sha256']):
        alert(u['username'],'integrity_failure',f'Redaction source hash failed: {docid}')
        raise HTTPException(500,'Stored document hash mismatch')
    return d,raw

def _masked_preview(value:str)->str:
    return '•'*max(4,min(18,len(value)-2))+value[-2:] if len(value)>2 else '••••'

@app.post('/api/documents/{docid}/redaction/analyze')
def analyze_redaction(request:Request,docid:str,payload:dict=Body(default={}),u=Depends(need_user)):
    d,raw=_source_for_redaction(request,docid,u)
    threshold=payload.get('threshold',.80)
    if isinstance(threshold,bool) or not isinstance(threshold,(int,float)) or not .50<=threshold<=.99: raise HTTPException(422,'Confidence threshold must be between 0.50 and 0.99')
    status,headers,body=redactor_request('/analyze',raw,d['name'],{'threshold':str(threshold)})
    try: result=json.loads(body)
    except (json.JSONDecodeError,UnicodeDecodeError) as exc: raise HTTPException(502,'Redaction service returned an invalid analysis') from exc
    reveal=bool(payload.get('reveal_values',False))
    findings=[]
    for item in result.get('findings',[]):
        finding={k:item[k] for k in ('type','confidence','source','location','block_id','start','end') if k in item}
        if 'value' in item: finding['value']=item['value'] if reveal else _masked_preview(str(item['value']))
        findings.append(finding)
    metadata=result.get('metadata',{})
    audit(u['username'],'pii_analysis',docid,'success',{'entity_counts':metadata.get('entity_counts',{}),'entity_total':metadata.get('entity_total',0),'sensitive_images':metadata.get('sensitive_images',0),'threshold':threshold})
    return {'document_id':docid,'metadata':metadata,'findings':findings,'values_revealed':reveal}

@app.post('/api/documents/{docid}/redaction/create')
def create_redacted_copy(request:Request,docid:str,payload:dict=Body(...),u=Depends(need_user)):
    d,raw=_source_for_redaction(request,docid,u)
    types=payload.get('types')
    if not isinstance(types,list) or any(not isinstance(x,str) for x in types): raise HTTPException(422,'PII categories must be a list')
    valid_types={'PERSON','EMAIL','PHONE','COMPANY','ADDRESS','SSN','CREDIT_CARD','DOB','IP_ADDRESS','PAN','AADHAAR','PASSPORT','DRIVING_LICENSE','VOTER_ID','BANK_ACCOUNT','IFSC','UPI','GSTIN','GOVERNMENT_ID','RELATIVE_NAME'}
    types=sorted(set(types))
    if not set(types)<=valid_types: raise HTTPException(422,'Unsupported PII category selected')
    mode=payload.get('mode','mask')
    if mode not in {'mask','pseudonymize'}: raise HTTPException(422,'Choose mask or pseudonymize mode')
    threshold=payload.get('threshold',.80)
    if isinstance(threshold,bool) or not isinstance(threshold,(int,float)) or not .50<=threshold<=.99: raise HTTPException(422,'Confidence threshold must be between 0.50 and 0.99')
    redact_images=payload.get('redact_images',True)
    if not isinstance(redact_images,bool): raise HTTPException(422,'Image redaction option must be true or false')
    if not types and not redact_images: raise HTTPException(422,'Select a PII category or enable sensitive-image redaction')
    fields={'selected_types':json.dumps(types,separators=(',',':')),'mode':mode,'threshold':str(threshold),'redact_images':str(redact_images).lower()}
    _,headers,output=redactor_request('/redact',raw,d['name'],fields)
    try:
        encoded=next((value for key,value in headers.items() if key.casefold()=='x-aegis-redaction-metadata'),'')
        metadata=json.loads(base64.urlsafe_b64decode(encoded+'='*((4-len(encoded)%4)%4)))
    except (ValueError,TypeError,binascii.Error,json.JSONDecodeError) as exc: raise HTTPException(502,'Redaction service returned invalid verification metadata') from exc
    if not sniff(output,'.docx'): raise HTTPException(502,'Redaction service did not return a valid DOCX file')
    clean,scan_result=malware_scan(output)
    if not clean:
        audit(u['username'],'pii_redaction',docid,'rejected',{'reason':'derivative_scanner_rejected','scanner':scan_result})
        raise HTTPException(422,'Malware scanner rejected the redacted derivative')
    digest=hashlib.sha256(output).hexdigest(); derivative_id=secrets.token_urlsafe(18); record_id=secrets.token_urlsafe(16); stamp=now()
    suffix='.pseudonymized.docx' if mode=='pseudonymize' else '.redacted.docx'
    name=Path(d['name']).stem[:150]+suffix; dest=OBJECTS/(derivative_id+'.vault')
    encrypted,wrapped_key=seal_object(output); dest.write_bytes(encrypted)
    try:
        with db() as c:
            c.execute('INSERT INTO documents(id,owner_id,name,media_type,size,classification,status,object_path,sha256,created,retention_until,wrapped_key,encryption_mode) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',(derivative_id,d['owner_id'],name,'application/vnd.openxmlformats-officedocument.wordprocessingml.document',len(output),d['classification'],'ready',str(dest),digest,stamp,d['retention_until'],wrapped_key,'server'))
            c.execute('INSERT INTO versions(document_id,version,object_path,sha256,size,created,actor,wrapped_key,encryption_mode) VALUES(?,?,?,?,?,?,?,?,?)',(derivative_id,1,str(dest),digest,len(output),stamp,u['username'],wrapped_key,'server'))
            c.execute('INSERT INTO redactions(id,source_document_id,derivative_document_id,actor_user_id,mode,selected_types,threshold,entity_counts,image_report,source_sha256,derivative_sha256,engine_version,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',(record_id,docid,derivative_id,u['id'],mode,json.dumps(types),float(threshold),json.dumps(metadata.get('entity_counts',{}),sort_keys=True),json.dumps({k:metadata.get(k,0) for k in ('embedded_images','ocr_images','sensitive_images','redacted_images')}),d['sha256'],digest,metadata.get('engine','unknown'),stamp))
    except Exception:
        dest.unlink(missing_ok=True); raise
    audit(u['username'],'pii_redaction_create',derivative_id,'success',{'source_document':docid,'mode':mode,'selected_types':types,'entity_counts':metadata.get('entity_counts',{}),'redacted_images':metadata.get('redacted_images',0),'scanner':scan_result,'sha256':digest})
    return {'id':derivative_id,'redaction_id':record_id,'source_document_id':docid,'name':name,'size':len(output),'sha256':digest,'mode':mode,'metadata':metadata,'status':'ready'}

@app.get('/api/documents/{docid}/redactions')
def redaction_history(request:Request,docid:str,u=Depends(need_user)):
    d=get_doc(docid)
    if d['owner_id']!=u['id'] and u['role']!='admin': raise HTTPException(403,'Only the document owner or an administrator may review redaction history')
    with db() as c:
        rows=c.execute('SELECT r.*,s.name AS source_name,o.name AS derivative_name FROM redactions r JOIN documents s ON s.id=r.source_document_id JOIN documents o ON o.id=r.derivative_document_id WHERE r.source_document_id=? OR r.derivative_document_id=? ORDER BY r.created DESC',(docid,docid)).fetchall()
    return {'redactions':[{'id':r['id'],'source_document_id':r['source_document_id'],'source_name':r['source_name'],'derivative_document_id':r['derivative_document_id'],'derivative_name':r['derivative_name'],'mode':r['mode'],'selected_types':json.loads(r['selected_types']),'threshold':r['threshold'],'entity_counts':json.loads(r['entity_counts']),'image_report':json.loads(r['image_report']),'source_sha256':r['source_sha256'],'derivative_sha256':r['derivative_sha256'],'engine_version':r['engine_version'],'created':r['created']} for r in rows]}

@app.post('/api/documents')
async def upload(request:Request,file:UploadFile=File(...),classification:str=Form('Internal'),retention_days:int|None=Form(None),u=Depends(need_user)):
    csrf(request)
    if classification not in CLASSIFICATIONS: raise HTTPException(422,'Unknown classification')
    if u['role']!='admin' and CLASSIFICATIONS[classification]>CLASSIFICATIONS['Confidential']: raise HTTPException(403,'Only administrators can assign Restricted classification')
    name=Path(file.filename or 'upload').name[:180]
    ext=Path(name).suffix.lower()
    if ext not in ALLOWED_EXT: raise HTTPException(415,'File extension is not allowed')
    raw=await file.read(MAX_BYTES+1)
    if not raw or len(raw)>MAX_BYTES: raise HTTPException(413,'File is empty or exceeds 10 MiB')
    media=sniff(raw,ext)
    if not media: raise HTTPException(415,'File content does not match an allowed type')
    findings=dlp_scan(raw)
    high=any(f['severity']=='high' for f in findings)
    docid=secrets.token_urlsafe(18); stamp=now(); staged=QUARANTINE/(docid+'.pending')
    staged.write_bytes(raw)
    clean,scan_result=malware_scan(raw)
    if not clean:
        staged.unlink(missing_ok=True); audit(u['username'],'upload',docid,'rejected',{'scanner':scan_result}); alert(u['username'],'malware_detected',f'Upload rejected by scanner: {docid}'); raise HTTPException(422,'Upload rejected by malware scanner')
    if high:
        staged.unlink(missing_ok=True); audit(u['username'],'upload',docid,'blocked',{'dlp':findings}); raise HTTPException(422,detail={'message':'DLP policy blocked this document','findings':findings})
    encrypted,wrapped_key=seal_object(raw); dest=OBJECTS/(docid+'.vault'); dest.write_bytes(encrypted); staged.unlink(missing_ok=True)
    until=now() if retention_days is not None and retention_days<=0 else (datetime.fromtimestamp(time.time()+min(retention_days,3650)*86400,timezone.utc).isoformat() if retention_days else None)
    with db() as c:
        c.execute('INSERT INTO documents(id,owner_id,name,media_type,size,classification,status,object_path,sha256,created,retention_until,wrapped_key) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(docid,u['id'],name,media,len(raw),classification,'ready',str(dest),hashlib.sha256(raw).hexdigest(),stamp,until,wrapped_key))
        c.execute('INSERT INTO versions(document_id,version,object_path,sha256,size,created,actor,wrapped_key) VALUES(?,?,?,?,?,?,?,?)',(docid,1,str(dest),hashlib.sha256(raw).hexdigest(),len(raw),stamp,u['username'],wrapped_key))
    audit(u['username'],'upload',docid,'success',{'classification':classification,'dlp_findings':findings,'encrypted':True,'scanner':scan_result})
    if findings: alert(u['username'],'dlp_match',f'{len(findings)} DLP rule(s) matched on {docid}')
    return {'id':docid,'name':name,'status':'ready','classification':classification,'dlp_findings':findings}

@app.post('/api/documents/client-encrypted')
async def upload_client_encrypted(request:Request,file:UploadFile=File(...),display_name:str=Form(...),classification:str=Form('Internal'),u=Depends(need_user)):
    csrf(request)
    if classification not in CLASSIFICATIONS: raise HTTPException(422,'Unknown classification')
    if CLASSIFICATIONS[classification]>=CLASSIFICATIONS['Restricted'] and u['role']!='admin': raise HTTPException(403,'Restricted files require an administrator')
    ciphertext_name=Path(file.filename or 'encrypted.aegis').name[:180]
    if Path(ciphertext_name).suffix.lower()!='.aegis': raise HTTPException(415,'Client-encrypted objects must use the .aegis extension')
    name=Path(display_name).name[:180]
    encrypted=await file.read(MAX_BYTES+1)
    if len(encrypted)<28 or len(encrypted)>MAX_BYTES: raise HTTPException(413,'Encrypted file is invalid or exceeds 10 MiB')
    # Opaque client ciphertext cannot be scanned or DLP-inspected by this server.
    docid=secrets.token_urlsafe(18); dest=OBJECTS/(docid+'.client'); dest.write_bytes(encrypted); stamp=now(); digest=hashlib.sha256(encrypted).hexdigest()
    with db() as c:
        c.execute("INSERT INTO documents(id,owner_id,name,media_type,size,classification,status,object_path,sha256,created,encryption_mode) VALUES(?,?,?,?,?,?, 'ready',?,?,?,'client')",(docid,u['id'],name,'application/octet-stream',len(encrypted),classification,str(dest),digest,stamp))
        c.execute("INSERT INTO versions(document_id,version,object_path,sha256,size,created,actor,encryption_mode) VALUES(?,1,?,?,?,?,?,'client')",(docid,str(dest),digest,len(encrypted),stamp,u['username']))
    audit(u['username'],'client_encrypted_upload',docid,'success',{'cipher':'AES-GCM','server_scan':'not_possible','ciphertext_sha256':digest})
    return {'id':docid,'name':name,'status':'ready','encryption_mode':'client','server_inspection':'unavailable for client ciphertext'}

@app.get('/api/documents/{docid}/download')
def download(request:Request,docid:str,u=Depends(need_user)):
    d=get_doc(docid)
    with db() as c: s=c.execute('SELECT * FROM shares WHERE document_id=? AND revoked=0 AND expires>? AND (owner_id=? OR recipient=?) ORDER BY created DESC LIMIT 1',(docid,time.time(),u['id'],u['username'])).fetchone()
    ok,why=policy(u,d,'download',s)
    if not ok: audit(u['username'],'download',docid,'denied',{'reason':why}); raise HTTPException(403,'Download not authorized')
    try: raw=Path(d['object_path']).read_bytes() if d['encryption_mode']=='client' else open_object(Path(d['object_path']).read_bytes(),d['wrapped_key'])
    except (InvalidToken,OSError): alert(u['username'],'integrity_failure',f'Document integrity check failed: {docid}'); raise HTTPException(500,'Stored document failed integrity verification')
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),d['sha256']): raise HTTPException(500,'Stored document hash mismatch')
    if s and s['owner_id']!=u['id']:
        with db() as c:
            c.execute('UPDATE shares SET downloads=downloads+1 WHERE id=?',(s['id'],))
            if s['max_downloads'] is not None and s['downloads']+1>=s['max_downloads']: c.execute('UPDATE shares SET revoked=1 WHERE id=?',(s['id'],))
    audit(u['username'],'download',docid,'success',{'sha256':d['sha256']})
    return Response(raw,media_type='application/octet-stream' if d['encryption_mode']=='client' else d['media_type'],headers={'Content-Disposition':f"attachment; filename*=UTF-8''{quote(d['name'])}",'X-Content-Type-Options':'nosniff','Cache-Control':'no-store','X-Aegis-Encryption':d['encryption_mode']})

@app.post('/api/documents/{docid}/versions')
async def upload_version(request:Request,docid:str,file:UploadFile=File(...),u=Depends(need_user)):
    csrf(request); d=get_doc(docid)
    if d['encryption_mode']=='client': raise HTTPException(409,'Client-encrypted files require a new client-side encrypted upload')
    if d['owner_id']!=u['id'] and u['role']!='admin': raise HTTPException(403,'Only the owner may create a version')
    name=Path(file.filename or d['name']).name[:180]; ext=Path(name).suffix.lower()
    if ext not in ALLOWED_EXT: raise HTTPException(415,'File extension is not allowed')
    raw=await file.read(MAX_BYTES+1)
    if not raw or len(raw)>MAX_BYTES or not sniff(raw,ext): raise HTTPException(415,'Invalid or oversized document')
    findings=dlp_scan(raw)
    if any(x['severity']=='high' for x in findings): raise HTTPException(422,'DLP policy blocked this version')
    digest=hashlib.sha256(raw).hexdigest(); version=d['version']+1; dest=OBJECTS/f'{docid}-v{version}.vault'
    encrypted,wrapped_key=seal_object(raw); dest.write_bytes(encrypted)
    with db() as c:
        c.execute('INSERT INTO versions(document_id,version,object_path,sha256,size,created,actor,wrapped_key) VALUES(?,?,?,?,?,?,?,?)',(docid,version,str(dest),digest,len(raw),now(),u['username'],wrapped_key))
        c.execute('UPDATE documents SET object_path=?,sha256=?,size=?,version=?,name=?,wrapped_key=? WHERE id=?',(str(dest),digest,len(raw),version,name,wrapped_key,docid))
    audit(u['username'],'version_create',docid,'success',{'version':version,'sha256':digest})
    return {'version':version,'sha256':digest}

@app.get('/api/documents/{docid}/versions')
def versions(request:Request,docid:str,u=Depends(need_user)):
    d=get_doc(docid); ok,_=policy(u,d,'view')
    if not ok and u['role']!='admin': raise HTTPException(403,'Not authorized')
    with db() as c: rows=c.execute('SELECT version,sha256,size,created,actor FROM versions WHERE document_id=? ORDER BY version DESC',(docid,)).fetchall()
    return {'versions':[dict(x) for x in rows]}

@app.post('/api/documents/{docid}/versions/{version}/restore')
def restore_version(request:Request,docid:str,version:int,u=Depends(need_user)):
    csrf(request); d=get_doc(docid)
    if d['encryption_mode']=='client': raise HTTPException(409,'Client-encrypted files require client-side re-upload for versioning')
    if d['owner_id']!=u['id'] and u['role']!='admin': raise HTTPException(403,'Only the owner may restore a version')
    with db() as c: v=c.execute('SELECT * FROM versions WHERE document_id=? AND version=?',(docid,version)).fetchone()
    if not v: raise HTTPException(404,'Version not found')
    raw=open_object(Path(v['object_path']).read_bytes(),v['wrapped_key']); new=d['version']+1; dest=OBJECTS/f'{docid}-v{new}.vault'; encrypted,wrapped_key=seal_object(raw); dest.write_bytes(encrypted); digest=hashlib.sha256(raw).hexdigest()
    with db() as c:
        c.execute('INSERT INTO versions(document_id,version,object_path,sha256,size,created,actor,wrapped_key) VALUES(?,?,?,?,?,?,?,?)',(docid,new,str(dest),digest,len(raw),now(),u['username'],wrapped_key))
        c.execute('UPDATE documents SET object_path=?,sha256=?,size=?,version=?,wrapped_key=? WHERE id=?',(str(dest),digest,len(raw),new,wrapped_key,docid))
    audit(u['username'],'version_restore',docid,'success',{'source_version':version,'new_version':new})
    return {'restored_from':version,'version':new}

@app.post('/api/documents/{docid}/shares')
def create_share(request:Request,docid:str,recipient:str|None=Form(None),permissions:str=Form('view,download'),hours:int=Form(24),max_downloads:int|None=Form(None),u=Depends(need_user)):
    csrf(request); d=get_doc(docid); ok,_=policy(u,d,'share')
    if not ok: raise HTTPException(403,'Only owner or administrator may share')
    if d['classification']=='Restricted' and u['role']!='admin': raise HTTPException(403,'Restricted documents require an administrator')
    perms=sorted(set(x.strip() for x in permissions.split(',') if x.strip()))
    if not perms or not set(perms)<={'view','download'}: raise HTTPException(422,'Share permission must be view and/or download')
    if hours<1 or hours>720: raise HTTPException(422,'Share duration must be 1 to 720 hours')
    if max_downloads is not None and not 1<=max_downloads<=1000: raise HTTPException(422,'Download limit must be 1 to 1000')
    token=secrets.token_urlsafe(32); sid=secrets.token_urlsafe(16)
    with db() as c: c.execute('INSERT INTO shares(id,document_id,owner_id,recipient,token_hash,permissions,expires,max_downloads,created) VALUES(?,?,?,?,?,?,?,?,?)',(sid,docid,u['id'],recipient.strip() if recipient else None,hashlib.sha256(token.encode()).hexdigest(),json.dumps(perms),time.time()+hours*3600,max_downloads,now()))
    audit(u['username'],'share_create',docid,'success',{'permissions':perms,'hours':hours,'recipient':bool(recipient)})
    return {'id':sid,'token':token,'url':f'/share/{token}','expires_in_hours':hours,'permissions':perms}

@app.get('/api/shares')
def list_shares(request:Request,u=Depends(need_user)):
    with db() as c:
        rows=c.execute('SELECT s.*,d.name FROM shares s JOIN documents d ON d.id=s.document_id WHERE s.owner_id=? ORDER BY s.created DESC',(u['id'],)).fetchall()
    return {'shares':[{'id':s['id'],'document':s['name'],'recipient':s['recipient'],'permissions':json.loads(s['permissions']),'expires':s['expires'],'revoked':bool(s['revoked']),'downloads':s['downloads']} for s in rows]}

@app.post('/api/shares/{sid}/revoke')
def revoke_share(request:Request,sid:str,u=Depends(need_user)):
    csrf(request)
    with db() as c: s=c.execute('SELECT * FROM shares WHERE id=?',(sid,)).fetchone()
    if not s: raise HTTPException(404,'Share not found')
    if s['owner_id']!=u['id'] and u['role']!='admin': raise HTTPException(403,'Not authorized')
    with db() as c: c.execute('UPDATE shares SET revoked=1 WHERE id=?',(sid,))
    audit(u['username'],'share_revoke',s['document_id']); return {'ok':True}

@app.get('/share/{token}')
def public_share(token:str):
    token_hash=hashlib.sha256(token.encode()).hexdigest()
    with db() as c: s=c.execute('SELECT * FROM shares WHERE token_hash=?',(token_hash,)).fetchone()
    if not s or s['revoked'] or s['expires']<time.time() or 'view' not in json.loads(s['permissions']): raise HTTPException(404,'Share is unavailable')
    if s['recipient']: raise HTTPException(401,'This share requires recipient sign-in')
    d=get_doc(s['document_id'])
    if d['deleted'] or d['status']!='ready': raise HTTPException(404,'Share is unavailable')
    return {'document_id':s['document_id'],'name':d['name'],'permissions':json.loads(s['permissions']),'expires':s['expires'],'download_url':f'/share/{token}/download' if 'download' in json.loads(s['permissions']) else None}

@app.get('/api/public-shares/{token}')
def public_share_metadata(token:str):
    token_hash=hashlib.sha256(token.encode()).hexdigest()
    with db() as c: s=c.execute('SELECT * FROM shares WHERE token_hash=?',(token_hash,)).fetchone()
    if not s or s['revoked'] or s['expires']<time.time() or s['recipient'] or 'view' not in json.loads(s['permissions']): raise HTTPException(404,'Share unavailable')
    d=get_doc(s['document_id'])
    return {'document_id':d['id'],'name':d['name'],'encryption_mode':d['encryption_mode'],'download_allowed':'download' in json.loads(s['permissions'])}

@app.get('/share/{token}/download')
def share_download(token:str):
    token_hash=hashlib.sha256(token.encode()).hexdigest()
    with db() as c:
        s=c.execute('SELECT * FROM shares WHERE token_hash=?',(token_hash,)).fetchone()
        if not s or s['revoked'] or s['expires']<time.time() or s['recipient'] or 'download' not in json.loads(s['permissions']): raise HTTPException(404,'Share is unavailable')
        if s['max_downloads'] is not None and s['downloads']>=s['max_downloads']: raise HTTPException(410,'Share download limit reached')
        d=c.execute('SELECT * FROM documents WHERE id=?',(s['document_id'],)).fetchone()
        if not d or d['deleted'] or d['status']!='ready': raise HTTPException(404,'Share is unavailable')
        c.execute('UPDATE shares SET downloads=downloads+1 WHERE id=?',(s['id'],))
        if s['max_downloads'] is not None and s['downloads']+1>=s['max_downloads']: c.execute('UPDATE shares SET revoked=1 WHERE id=?',(s['id'],))
    try: raw=Path(d['object_path']).read_bytes() if d['encryption_mode']=='client' else open_object(Path(d['object_path']).read_bytes(),d['wrapped_key'])
    except (InvalidToken,OSError): alert('share-link','integrity_failure',f'Shared document integrity failed: {d["id"]}'); raise HTTPException(500,'Stored document failed integrity verification')
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),d['sha256']): raise HTTPException(500,'Stored document hash mismatch')
    audit('share-link','share_download',d['id'],'success',{'share_id':s['id']})
    return Response(raw,media_type='application/octet-stream' if d['encryption_mode']=='client' else d['media_type'],headers={'Content-Disposition':f"attachment; filename*=UTF-8''{quote(d['name'])}",'X-Content-Type-Options':'nosniff','Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Aegis-Encryption':d['encryption_mode']})

@app.get('/api/documents/{docid}/events')
def doc_events(request:Request,docid:str,u=Depends(need_user)):
    d=get_doc(docid); ok,_=policy(u,d,'view')
    if not ok and u['role']!='admin': raise HTTPException(403,'Not authorized')
    with db() as c: rows=c.execute('SELECT timestamp,actor,action,outcome,detail,event_hash FROM events WHERE resource=? ORDER BY id DESC LIMIT 100',(docid,)).fetchall()
    return {'events':[dict(r) for r in rows]}

@app.get('/api/admin/overview')
def overview(request:Request,u=Depends(need_admin)):
    with db() as c:
        counts={t:c.execute('SELECT COUNT(*) FROM '+t).fetchone()[0] for t in ['users','documents','shares','events','alerts']}
        alerts=[dict(a) for a in c.execute("SELECT * FROM alerts WHERE status='open' ORDER BY id DESC LIMIT 50").fetchall()]
        users=[{'id':x['id'],'username':x['username'],'role':x['role'],'active':bool(x['active'])} for x in c.execute('SELECT * FROM users').fetchall()]
    return {'counts':counts,'alerts':alerts,'users':users,'integrity':verify_chain()}

@app.get('/api/admin/metrics')
def metrics(request:Request,u=Depends(need_admin)):
    with db() as c:
        values={name:c.execute(sql).fetchone()[0] for name,sql in {
            'users':'SELECT COUNT(*) FROM users','documents':'SELECT COUNT(*) FROM documents WHERE deleted=0',
            'open_alerts':'SELECT COUNT(*) FROM alerts WHERE status="open"','audit_events':'SELECT COUNT(*) FROM events'}.items()}
        values['active_shares']=c.execute('SELECT COUNT(*) FROM shares WHERE revoked=0 AND expires>?',(time.time(),)).fetchone()[0]
        version=c.execute('SELECT MAX(version) FROM schema_migrations').fetchone()[0]
    data_bytes=sum(p.stat().st_size for p in OBJECTS.glob('*') if p.is_file())
    backup_bytes=sum(p.stat().st_size for p in BACKUPS.glob('*.zip') if p.is_file())
    scanner='clamav-required' if os.getenv('AEGIS_CLAMAV_REQUIRED')=='1' else ('clamav-configured' if os.getenv('AEGIS_CLAMD_HOST') else 'development-signature-only')
    return {'uptime_seconds':round(time.time()-STARTED_AT,1),'database_bytes':DB.stat().st_size if DB.exists() else 0,'object_bytes':data_bytes,'backup_bytes':backup_bytes,'scanner_mode':scanner,'schema_version':version,'counts':values}

@app.post('/api/admin/users')
def create_user(request:Request,username:str=Form(...),password:str=Form(...),role:str=Form('user'),u=Depends(need_admin)):
    csrf(request); username=username.strip()
    if not re.fullmatch(r'[A-Za-z0-9_.-]{3,32}',username): raise HTTPException(422,'Username must be 3–32 safe characters')
    if len(password)<12: raise HTTPException(422,'Password must be at least 12 characters')
    if role not in {'user','reviewer','auditor','admin'}: raise HTTPException(422,'Invalid role')
    try:
        with db() as c: c.execute('INSERT INTO users(username,password_hash,role,created) VALUES(?,?,?,?)',(username,PH.hash(password),role,now()))
    except sqlite3.IntegrityError: raise HTTPException(409,'Username already exists')
    audit(u['username'],'user_create',username,'success',{'role':role}); return {'username':username,'role':role}

@app.post('/api/admin/users/{uid}/suspend')
def suspend(request:Request,uid:int,u=Depends(need_admin)):
    csrf(request)
    with db() as c:
        target=c.execute('SELECT * FROM users WHERE id=?',(uid,)).fetchone()
        if not target: raise HTTPException(404,'User not found')
        if target['id']==u['id']: raise HTTPException(422,'Cannot suspend the current administrator')
        c.execute('UPDATE users SET active=0 WHERE id=?',(uid,)); c.execute('UPDATE shares SET revoked=1 WHERE owner_id=? OR recipient=?',(uid,target['username']))
    audit(u['username'],'user_suspend',target['username']); return {'ok':True}

def verify_chain():
    with db() as c: rows=c.execute('SELECT * FROM events ORDER BY id').fetchall()
    prev='0'*64
    for r in rows:
        body='|'.join((r['timestamp'],r['actor'],r['action'],r['resource'] or '',r['outcome'],r['detail'],prev))
        if r['previous_hash']!=prev or not hmac.compare_digest(hashlib.sha256(body.encode()).hexdigest(),r['event_hash']): return {'valid':False,'checked':r['id']-1,'failed_event':r['id']}
        prev=r['event_hash']
    return {'valid':True,'checked':len(rows),'head':prev}

def audit_signing_key()->bytes:
    raw=base64.urlsafe_b64decode(os.getenv('AEGIS_SECRET','').encode()) if os.getenv('AEGIS_SECRET') else base64.urlsafe_b64decode((DATA/'.key').read_bytes())
    return hmac.new(raw,b'aegis-audit-checkpoint-v1',hashlib.sha256).digest()

@app.post('/api/admin/audit/checkpoint')
def create_checkpoint(request:Request,u=Depends(need_admin)):
    csrf(request); chain=verify_chain()
    if not chain['valid']: raise HTTPException(409,'Cannot checkpoint an invalid audit chain')
    payload={'version':1,'created':now(),'event_count':chain['checked'],'head':chain['head']}
    canonical=json.dumps(payload,sort_keys=True,separators=(',',':')).encode()
    checkpoint={**payload,'signature':hmac.new(audit_signing_key(),canonical,hashlib.sha256).hexdigest()}
    path=DATA/'checkpoints'; path.mkdir(exist_ok=True); target=path/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'.json')
    target.write_text(json.dumps(checkpoint,indent=2),encoding='utf-8')
    audit(u['username'],'audit_checkpoint_create',target.name,'success',{'event_count':chain['checked']})
    return {'checkpoint':checkpoint,'stored_as':target.name,'instruction':'Copy this signed checkpoint to separately controlled storage to anchor the current audit head.'}

@app.post('/api/admin/audit/checkpoint/verify')
def verify_checkpoint(request:Request,checkpoint:dict=Body(...),u=Depends(need_admin)):
    csrf(request); signature=checkpoint.get('signature',''); payload={k:v for k,v in checkpoint.items() if k!='signature'}
    expected=hmac.new(audit_signing_key(),json.dumps(payload,sort_keys=True,separators=(',',':')).encode(),hashlib.sha256).hexdigest()
    valid=hmac.compare_digest(signature,expected)
    current=verify_chain(); count=checkpoint.get('event_count')
    with db() as c: anchored=c.execute('SELECT event_hash FROM events ORDER BY id LIMIT 1 OFFSET ?',((count or 0)-1,)).fetchone() if isinstance(count,int) and count>0 else None
    prefix_head=anchored['event_hash'] if anchored else ('0'*64 if count==0 else None)
    matches=valid and current['valid'] and isinstance(count,int) and 0<=count<=current['checked'] and prefix_head==checkpoint.get('head')
    audit(u['username'],'audit_checkpoint_verify',None,'success' if matches else 'failure',{'signature_valid':valid,'head_matches':matches})
    return {'signature_valid':valid,'matches_anchored_prefix':matches,'current':current}

@app.post('/api/admin/audit/replicate')
def replicate_audit_checkpoint(request:Request,u=Depends(need_admin)):
    sink=os.getenv('AEGIS_AUDIT_SINK_URL','').strip(); token=os.getenv('AEGIS_AUDIT_SINK_TOKEN','')
    if not sink: raise HTTPException(503,'Configure an external audit sink URL to enable replication')
    if not sink.startswith('https://'): raise HTTPException(422,'Audit sink must use HTTPS')
    checkpoint_result=create_checkpoint(request,u)
    payload=json.dumps(checkpoint_result['checkpoint']).encode()
    headers={'Content-Type':'application/json','Idempotency-Key':checkpoint_result['checkpoint']['head']}
    if token: headers['Authorization']='Bearer '+token
    req=urllib.request.Request(sink,data=payload,headers=headers,method='POST')
    try:
        with urllib.request.urlopen(req,timeout=10) as response:
            status=response.status
            if status<200 or status>=300: raise HTTPException(502,'Audit sink rejected checkpoint')
    except urllib.error.HTTPError as exc: raise HTTPException(502,f'Audit sink returned HTTP {exc.code}')
    except (urllib.error.URLError,TimeoutError) as exc: raise HTTPException(502,'Audit sink connection failed') from exc
    audit(u['username'],'audit_checkpoint_replicate',None,'success',{'sink_host':urlparse(sink).hostname,'status':status})
    return {'replicated':True,'sink_host':urlparse(sink).hostname,'status':status,'checkpoint_head':checkpoint_result['checkpoint']['head']}

@app.get('/api/admin/audit/verify')
def audit_verify(request:Request,u=Depends(need_admin)):
    result=verify_chain(); audit(u['username'],'audit_verify',None,'success' if result['valid'] else 'failure',result); return result

@app.get('/api/admin/audit')
def audit_list(request:Request,limit:int=100,u=Depends(need_admin)):
    limit=max(1,min(limit,500))
    with db() as c: rows=c.execute('SELECT * FROM events ORDER BY id DESC LIMIT ?',(limit,)).fetchall()
    return {'events':[dict(r) for r in rows]}

@app.post('/api/admin/alerts/{alert_id}/resolve')
def resolve_alert(request:Request,alert_id:int,u=Depends(need_admin)):
    csrf(request)
    with db() as c: c.execute("UPDATE alerts SET status='resolved' WHERE id=?",(alert_id,)); a=c.execute('SELECT * FROM alerts WHERE id=?',(alert_id,)).fetchone()
    if not a: raise HTTPException(404,'Alert not found')
    audit(u['username'],'alert_resolve',str(alert_id)); return {'ok':True}

@app.post('/api/admin/incidents')
def incident(request:Request,actor:str=Form(...),alert_id:int|None=Form(None),u=Depends(need_admin)):
    csrf(request)
    with db() as c:
        target=c.execute('SELECT * FROM users WHERE username=?',(actor,)).fetchone()
        if not target: raise HTTPException(404,'User not found')
        if target['id']==u['id']: raise HTTPException(422,'Cannot contain the current administrator')
        c.execute('UPDATE users SET active=0 WHERE id=?',(target['id'],)); c.execute('UPDATE shares SET revoked=1 WHERE owner_id=? OR recipient=?',(target['id'],actor))
        actions=['account_suspended','shares_revoked','sessions_invalidated']
        iid=secrets.token_urlsafe(16); c.execute('INSERT INTO incidents(id,alert_id,actor,actions,created,status) VALUES(?,?,?,?,?,?)',(iid,alert_id,actor,json.dumps(actions),now(),'contained'))
    audit(u['username'],'incident_containment',iid,'success',{'subject':actor,'actions':actions}); return {'incident_id':iid,'actions':actions,'status':'contained'}

@app.get('/api/admin/incidents/{incident_id}/evidence')
def incident_evidence(request:Request,incident_id:str,u=Depends(need_admin)):
    with db() as c:
        item=c.execute('SELECT * FROM incidents WHERE id=?',(incident_id,)).fetchone()
        if not item: raise HTTPException(404,'Incident not found')
        events=c.execute('SELECT timestamp,actor,action,resource,outcome,detail,previous_hash,event_hash FROM events WHERE actor=? OR resource=? ORDER BY id',(item['actor'],incident_id)).fetchall()
        alert_row=c.execute('SELECT * FROM alerts WHERE id=?',(item['alert_id'],)).fetchone() if item['alert_id'] else None
    report={'incident':dict(item),'alert':dict(alert_row) if alert_row else None,'events':[dict(x) for x in events],'audit_integrity':verify_chain(),'exported_at':now(),'exported_by':u['username']}
    audit(u['username'],'incident_evidence_export',incident_id,'success')
    return JSONResponse(report,headers={'Content-Disposition':f'attachment; filename="incident-{incident_id}.json"','Cache-Control':'no-store'})

@app.post('/api/admin/policies/simulate')
def simulate_policy(request:Request,username:str=Form(...),docid:str=Form(...),action:str=Form(...),u=Depends(need_admin)):
    if action not in {'view','download','share'}: raise HTTPException(422,'Unsupported action')
    d=get_doc(docid)
    with db() as c: subject=c.execute('SELECT * FROM users WHERE username=?',(username,)).fetchone()
    if not subject: raise HTTPException(404,'User not found')
    with db() as c:
        share=c.execute('SELECT * FROM shares WHERE document_id=? AND recipient=? AND revoked=0 AND expires>? ORDER BY created DESC LIMIT 1',(docid,username,time.time())).fetchone()
    allowed,reason=policy(subject,d,action,share)
    if action=='share' and d['classification']=='Restricted' and subject['role']!='admin': allowed,reason=False,'restricted documents require administrator sharing'
    audit(u['username'],'policy_simulation',docid,'success',{'subject':username,'action':action,'decision':'allow' if allowed else 'deny'})
    return {'subject':username,'document_id':docid,'action':action,'decision':'allow' if allowed else 'deny','reason':reason,'policy_version':1}

@app.post('/api/admin/backup')
def backup(request:Request,u=Depends(need_admin)):
    csrf(request); stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'); target=BACKUPS/f'aegis-{stamp}.zip'
    manifest=[]
    snapshot=BACKUPS/(stamp+'.sqlite3')
    with db() as c:
        docs=c.execute('SELECT id,object_path,sha256 FROM documents WHERE deleted=0').fetchall()
        snap=sqlite3.connect(snapshot); c.backup(snap); snap.close()
    try:
        with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as z:
            z.write(snapshot,'aegis.sqlite3')
            for d in docs:
                p=Path(d['object_path'])
                if p.exists(): z.write(p,'objects/'+p.name); manifest.append({'id':d['id'],'sha256':d['sha256'],'object':p.name})
            z.writestr('manifest.json',json.dumps({'created':now(),'documents':manifest},indent=2))
    finally: snapshot.unlink(missing_ok=True)
    audit(u['username'],'backup_create',target.name,'success',{'objects':len(manifest)})
    return {'backup':target.name,'objects':len(manifest),'size':target.stat().st_size}

@app.get('/api/admin/backups')
def backups(request:Request,u=Depends(need_admin)):
    return {'backups':[{'name':p.name,'size':p.stat().st_size,'created':datetime.fromtimestamp(p.stat().st_mtime,timezone.utc).isoformat()} for p in sorted(BACKUPS.glob('*.zip'),reverse=True)]}

@app.post('/api/admin/keys/rotate')
def rotate_keys(request:Request,password:str=Form(...),totp_code:str=Form(''),u=Depends(need_admin)):
    csrf(request)
    try: password_ok=PH.verify(u['password_hash'],password)
    except Exception: password_ok=False
    if not password_ok: raise HTTPException(403,'Password reauthentication failed')
    with db() as c: mfa_row=c.execute('SELECT * FROM mfa WHERE user_id=? AND enabled=1',(u['id'],)).fetchone()
    if mfa_row and not valid_totp(_fernet().decrypt(mfa_row['secret_enc'].encode()).decode(),totp_code): raise HTTPException(403,'Valid authenticator code required')
    ring_path=DATA/'.keyring.json'
    if ring_path.exists(): keys=json.loads(ring_path.read_text(encoding='utf-8'))['keys']
    else:
        old=os.getenv('AEGIS_SECRET') or (DATA/'.key').read_text().strip()
        keys=[old]
    new_key=Fernet.generate_key().decode()
    if new_key in keys: raise HTTPException(500,'Key generation collision')
    expanded=MultiFernet([Fernet(new_key.encode()),*[Fernet(k.encode()) for k in keys]])
    # Rotate the master-key wrapping tokens; document ciphertext and backups remain
    # intact and recoverable because previous wrapping keys stay in the local keyring.
    with db() as c:
        fields=[]
        for table,column in [('documents','wrapped_key'),('versions','wrapped_key'),('mfa','secret_enc')]:
            for row in c.execute(f'SELECT rowid AS rid,{column} FROM {table} WHERE {column} IS NOT NULL').fetchall():
                try: rotated=expanded.rotate(row[column].encode()).decode()
                except InvalidToken: raise HTTPException(409,f'Cannot rotate an invalid wrapped key in {table}')
                fields.append((table,column,row['rid'],rotated))
    keyring={'active':new_key,'keys':[new_key,*keys],'rotated_at':now()}
    key_tmp=ring_path.with_suffix('.json.rotate'); key_tmp.write_text(json.dumps(keyring),encoding='utf-8')
    try: os.chmod(key_tmp,0o600)
    except OSError: pass
    os.replace(key_tmp,ring_path)
    with db() as c:
        for table,column,rowid,value in fields: c.execute(f'UPDATE {table} SET {column}=? WHERE rowid=?',(value,rowid))
    audit(u['username'],'encryption_key_rotation',None,'success',{'wrapped_keys':len(fields),'retained_old_keys':len(keys)})
    return {'rotated_wrapped_keys':len(fields),'key_versions_retained':len(keys)+1,'note':'Older keys remain available for backups and legacy objects. This keyring is local; move master-key custody to a KMS for production.'}

@app.post('/api/admin/backups/{backup_name}/restore')
def restore_backup(request:Request,backup_name:str,u=Depends(need_admin)):
    csrf(request)
    if Path(backup_name).name!=backup_name or not backup_name.endswith('.zip'): raise HTTPException(400,'Invalid backup name')
    source=BACKUPS/backup_name
    if not source.is_file(): raise HTTPException(404,'Backup not found')
    stage=Path(tempfile.mkdtemp(prefix='restore-',dir=BACKUPS))
    try:
        with zipfile.ZipFile(source) as z:
            names=z.namelist()
            if any(n not in {'aegis.sqlite3','manifest.json'} and (not n.startswith('objects/') or Path(n).name!=n.split('/')[-1]) for n in names): raise HTTPException(422,'Unsafe backup contents')
            if 'aegis.sqlite3' not in names or 'manifest.json' not in names: raise HTTPException(422,'Backup is incomplete')
            z.extract('aegis.sqlite3',stage); manifest=json.loads(z.read('manifest.json'))
            restored=sqlite3.connect(stage/'aegis.sqlite3'); restored.execute('PRAGMA integrity_check'); check=restored.execute('PRAGMA integrity_check').fetchone()[0]
            if check!='ok': restored.close(); raise HTTPException(422,'Backup database integrity check failed')
            docs=restored.execute('SELECT id,object_path,sha256,wrapped_key,encryption_mode FROM documents WHERE deleted=0').fetchall(); restored.close()
            for d in docs:
                item=next((x for x in manifest['documents'] if x['id']==d[0]),None)
                member='objects/'+item['object'] if item else ''
                if not item or member not in names: raise HTTPException(422,'Backup object manifest is incomplete')
                encrypted=z.read(member)
                try: plain=encrypted if d[4]=='client' else open_object(encrypted,d[3])
                except InvalidToken: raise HTTPException(422,'Backup encryption key does not match')
                if not hmac.compare_digest(hashlib.sha256(plain).hexdigest(),d[2]): raise HTTPException(422,'Backup object hash mismatch')
                out=stage/item['object']; out.write_bytes(encrypted)
        # Preserve a rollback copy before replacing data. Object names are generated identifiers.
        rollback=BACKUPS/('pre-restore-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')+'.sqlite3')
        with db() as c:
            snap=sqlite3.connect(rollback); c.backup(snap); snap.close()
        shutil.copy2(stage/'aegis.sqlite3',DB)
        for d in docs:
            item=next(x for x in manifest['documents'] if x['id']==d[0]); shutil.copy2(stage/item['object'],OBJECTS/item['object'])
        audit(u['username'],'backup_restore',backup_name,'success',{'documents':len(docs)})
        return {'restored':backup_name,'documents':len(docs),'rollback_snapshot':rollback.name}
    finally: shutil.rmtree(stage,ignore_errors=True)

@app.post('/api/admin/retention/run')
def retention(request:Request,u=Depends(need_admin)):
    csrf(request); cutoff=now()
    with db() as c: rows=c.execute('SELECT * FROM documents WHERE deleted=0 AND retention_until IS NOT NULL AND retention_until<=?',(cutoff,)).fetchall()
    removed=0
    for d in rows:
        Path(d['object_path']).unlink(missing_ok=True)
        with db() as c: c.execute('UPDATE documents SET deleted=1,status="deleted" WHERE id=?',(d['id'],)); c.execute('UPDATE shares SET revoked=1 WHERE document_id=?',(d['id'],))
        audit(u['username'],'retention_delete',d['id']); removed+=1
    return {'deleted':removed}

@app.get('/api/admin/policies')
def policies(request:Request,u=Depends(need_admin)):
    with db() as c: p=c.execute("SELECT value FROM settings WHERE key='policy_version'").fetchone()
    return {'version':int(p['value']),'classifications':CLASSIFICATIONS,'rules':['default deny','owner can manage own document','active share grants explicit actions','restricted documents require administrator sharing','document must pass scan and retention checks']}

@app.get('/api/admin/incidents')
def incidents(request:Request,u=Depends(need_admin)):
    with db() as c: rows=c.execute('SELECT * FROM incidents ORDER BY created DESC').fetchall()
    return {'incidents':[dict(r) for r in rows]}

@app.get('/api/admin/dlp')
def get_dlp(request:Request,u=Depends(need_admin)):
    with db() as c: rows=c.execute('SELECT * FROM dlp_patterns').fetchall()
    return {'patterns':[dict(r) for r in rows]}

@app.exception_handler(HTTPException)
async def safe_http_errors(request,exc): return JSONResponse({'detail':exc.detail},status_code=exc.status_code,headers=exc.headers)
