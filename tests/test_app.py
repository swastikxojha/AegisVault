import io
import os
import tempfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import socket
import struct
import threading

os.environ['AEGIS_DATA_DIR']=tempfile.mkdtemp(prefix='aegis-test-')
os.environ['AEGIS_SECRET']='X_H11gy68oNiB8EZXTR6qyTPZPYQgV6v4vO3g-eD_zI='
os.environ['AEGIS_ADMIN_PASSWORD']='AegisDemo!ChangeMe2026'

import pytest
from fastapi.testclient import TestClient
import app as vault

@pytest.fixture
def admin():
    # Keep test cases isolated even though this module imports one in-memory-style lab DB.
    with vault.db() as conn:
        conn.execute('DELETE FROM recovery_codes'); conn.execute('DELETE FROM mfa')
    c=TestClient(vault.app)
    r=c.post('/api/login',data={'username':'admin','password':'AegisDemo!ChangeMe2026'})
    assert r.status_code==200,r.text
    c.headers.update({'x-csrf-token':r.json()['csrf']})
    return c

def create_user(client,username,password='Student!Passphrase2026'):
    return client.post('/api/admin/users',data={'username':username,'password':password,'role':'user'})

def test_health_and_login(admin):
    assert admin.get('/api/health').json()['status']=='ok'
    assert admin.get('/api/me').json()['role']=='admin'

def test_authentication_required_and_csrf():
    c=TestClient(vault.app)
    assert c.get('/api/documents').status_code==401
    assert c.post('/api/login',data={'username':'admin','password':'bad'}).status_code==401
    assert TestClient(vault.app).post('/api/logout').status_code==401

def test_user_isolation_share_revoke_and_expiry(admin):
    assert create_user(admin,'alice').status_code==200
    assert create_user(admin,'bobby').status_code==200
    alice=TestClient(vault.app); x=alice.post('/api/login',data={'username':'alice','password':'Student!Passphrase2026'}).json(); alice.headers.update({'x-csrf-token':x['csrf']})
    bob=TestClient(vault.app); y=bob.post('/api/login',data={'username':'bobby','password':'Student!Passphrase2026'}).json(); bob.headers.update({'x-csrf-token':y['csrf']})
    doc=alice.post('/api/documents',files={'file':('notes.txt',b'hello secure world','text/plain')},data={'classification':'Internal'}).json()['id']
    assert bob.get('/api/documents').json()['documents']==[]
    assert bob.get(f'/api/documents/{doc}/download').status_code==403
    created=alice.post(f'/api/documents/{doc}/shares',data={'recipient':'bobby','permissions':'view,download','hours':1}).json()
    assert bob.get('/api/documents').json()['documents'][0]['id']==doc
    assert bob.get(f'/api/documents/{doc}/download').content==b'hello secure world'
    assert alice.post(f"/api/shares/{created['id']}/revoke").status_code==200
    assert bob.get(f'/api/documents/{doc}/download').status_code==403

def test_encrypted_storage_and_hash_validation(admin):
    r=admin.post('/api/documents',files={'file':('report.txt',b'contents not visible in object storage','text/plain')},data={'classification':'Confidential'})
    assert r.status_code==200,r.text
    doc=vault.get_doc(r.json()['id']); encrypted=Path(doc['object_path']).read_bytes()
    assert b'contents not visible' not in encrypted
    assert admin.get(f"/api/documents/{doc['id']}/download").content==b'contents not visible in object storage'
    Path(doc['object_path']).write_bytes(b'altered')
    assert admin.get(f"/api/documents/{doc['id']}/download").status_code==500
    # Restore test fixture so subsequent backup tests operate on a healthy vault.
    Path(doc['object_path']).write_bytes(encrypted)

def test_upload_validation_dlp_and_restricted_policy(admin):
    bad=admin.post('/api/documents',files={'file':('evil.exe',b'hello','application/octet-stream')},data={'classification':'Internal'})
    assert bad.status_code==415
    disguised=admin.post('/api/documents',files={'file':('bad.pdf',b'plain text','application/pdf')},data={'classification':'Internal'})
    assert disguised.status_code==415
    secret=admin.post('/api/documents',files={'file':('secret.txt',b'api_key=ABCDEFGHIJKLMNOPQRSTUV','text/plain')},data={'classification':'Internal'})
    assert secret.status_code==422
    restricted=admin.post('/api/documents',files={'file':('sensitive.txt',b'admin only','text/plain')},data={'classification':'Restricted'})
    assert restricted.status_code==200

def test_development_scanner_detects_canonical_eicar(monkeypatch):
    monkeypatch.delenv('AEGIS_CLAMD_HOST',raising=False)
    monkeypatch.setenv('AEGIS_CLAMAV_REQUIRED','0')
    eicar=b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    assert len(eicar)==68
    assert vault.malware_scan(eicar)==(False,'EICAR test signature')
    assert vault.malware_scan(b'ordinary harmless text')==(True,'development signature check only')

def test_audit_chain_backup_and_containment(admin):
    assert create_user(admin,'charlie').status_code==200
    d=admin.post('/api/documents',files={'file':('memo.txt',b'sample','text/plain')},data={'classification':'Internal'}).json()['id']
    result=admin.get('/api/admin/audit/verify').json(); assert result['valid']
    backup=admin.post('/api/admin/backup'); assert backup.status_code==200,backup.text
    path=vault.BACKUPS/backup.json()['backup']; assert path.exists()
    with zipfile_open(path) as z: assert 'manifest.json' in z.namelist() and 'objects/'+d+'.vault' in z.namelist()
    uid=next(u['id'] for u in admin.get('/api/admin/overview').json()['users'] if u['username']=='charlie')
    assert admin.post(f'/api/admin/users/{uid}/suspend').status_code==200
    c=TestClient(vault.app); assert c.post('/api/login',data={'username':'charlie','password':'Student!Passphrase2026'}).status_code==401

def test_versions_restore_and_public_bearer_share(admin):
    original=b'first version'; changed=b'second version'
    doc=admin.post('/api/documents',files={'file':('draft.txt',original,'text/plain')},data={'classification':'Internal'}).json()['id']
    version=admin.post(f'/api/documents/{doc}/versions',files={'file':('draft.txt',changed,'text/plain')})
    assert version.status_code==200,version.text
    assert admin.get(f'/api/documents/{doc}/download').content==changed
    assert len(admin.get(f'/api/documents/{doc}/versions').json()['versions'])==2
    assert admin.post(f'/api/documents/{doc}/versions/1/restore').json()['version']==3
    assert admin.get(f'/api/documents/{doc}/download').content==original
    share=admin.post(f'/api/documents/{doc}/shares',data={'permissions':'view,download','hours':1,'max_downloads':1}).json()
    assert admin.get(share['url']).status_code==200
    assert admin.get(share['url']+'/download').content==original
    assert admin.get(share['url']+'/download').status_code==404

def test_backup_restore_roundtrip(admin):
    content=b'restore this sample'
    doc=admin.post('/api/documents',files={'file':('restore.txt',content,'text/plain')},data={'classification':'Internal'}).json()['id']
    backed=admin.post('/api/admin/backup').json()['backup']
    d=vault.get_doc(doc); Path(d['object_path']).unlink()
    restored=admin.post(f'/api/admin/backups/{backed}/restore')
    assert restored.status_code==200,restored.text
    assert admin.get(f'/api/documents/{doc}/download').content==content

def test_totp_enrollment_and_login_challenge(admin):
    setup=admin.post('/api/me/mfa/setup')
    assert setup.status_code==200,setup.text
    secret=setup.json()['secret']; code=vault.totp(secret)
    enabled=admin.post('/api/me/mfa/enable',data={'code':code})
    assert enabled.status_code==200,enabled.text
    assert enabled.json()['enabled'] is True
    assert admin.post('/api/me/mfa/setup').status_code==409
    recovery=enabled.json()['recovery_codes'][0]
    no_code=TestClient(vault.app).post('/api/login',data={'username':'admin','password':'AegisDemo!ChangeMe2026'})
    assert no_code.status_code==401
    yes_code=TestClient(vault.app).post('/api/login',data={'username':'admin','password':'AegisDemo!ChangeMe2026','totp_code':vault.totp(secret)})
    assert yes_code.status_code==200
    recovery_client=TestClient(vault.app)
    assert recovery_client.post('/api/login',data={'username':'admin','password':'AegisDemo!ChangeMe2026','recovery_code':recovery}).status_code==200
    assert TestClient(vault.app).post('/api/login',data={'username':'admin','password':'AegisDemo!ChangeMe2026','recovery_code':recovery}).status_code==401

def test_login_throttling():
    c=TestClient(vault.app)
    for _ in range(5): assert c.post('/api/login',data={'username':'missing-user','password':'wrong'}).status_code==401
    assert c.post('/api/login',data={'username':'missing-user','password':'wrong'}).status_code==429

def test_signed_audit_checkpoint(admin):
    made=admin.post('/api/admin/audit/checkpoint')
    assert made.status_code==200,made.text
    checkpoint=made.json()['checkpoint']
    verified=admin.post('/api/admin/audit/checkpoint/verify',json=checkpoint)
    assert verified.status_code==200 and verified.json()['signature_valid'] and verified.json()['matches_anchored_prefix']
    checkpoint['head']='f'*64
    altered=admin.post('/api/admin/audit/checkpoint/verify',json=checkpoint)
    assert not altered.json()['signature_valid']

def test_external_audit_sink_is_optional_and_https_only(admin,monkeypatch):
    monkeypatch.delenv('AEGIS_AUDIT_SINK_URL',raising=False)
    assert admin.post('/api/admin/audit/replicate').status_code==503
    monkeypatch.setenv('AEGIS_AUDIT_SINK_URL','http://example.invalid/ingest')
    assert admin.post('/api/admin/audit/replicate').status_code==422

def test_admin_metrics_policy_simulation_and_incident_export(admin):
    assert create_user(admin,'delta').status_code==200
    doc=admin.post('/api/documents',files={'file':('policy.txt',b'plain policy sample','text/plain')},data={'classification':'Internal'}).json()['id']
    simulation=admin.post('/api/admin/policies/simulate',data={'username':'delta','docid':doc,'action':'download'})
    assert simulation.status_code==200 and simulation.json()['decision']=='deny'
    metric=admin.get('/api/admin/metrics')
    assert metric.status_code==200 and metric.json()['schema_version']==6
    contained=admin.post('/api/admin/incidents',data={'actor':'delta'}).json()
    evidence=admin.get(f"/api/admin/incidents/{contained['incident_id']}/evidence")
    assert evidence.status_code==200 and evidence.json()['incident']['actor']=='delta'

def test_concurrent_audit_writers_keep_chain_valid():
    def write(i): vault.audit(f'worker-{i}','concurrency_probe',str(i))
    with ThreadPoolExecutor(max_workers=8) as pool: list(pool.map(write,range(30)))
    assert vault.verify_chain()['valid']

def test_schema_migrations_are_idempotent():
    import sqlite3
    from migrations import apply_migrations
    conn=sqlite3.connect(':memory:')
    conn.executescript('CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied TEXT NOT NULL); INSERT INTO schema_migrations VALUES(1,"baseline"); CREATE TABLE documents(id TEXT,owner_id INTEGER,deleted INTEGER); CREATE TABLE versions(id INTEGER,document_id TEXT); CREATE TABLE shares(document_id TEXT,revoked INTEGER,expires REAL); CREATE TABLE events(resource TEXT,id INTEGER); CREATE TABLE alerts(status TEXT,id INTEGER);')
    apply_migrations(conn); apply_migrations(conn)
    assert conn.execute('SELECT MAX(version) FROM schema_migrations').fetchone()[0]==6
    assert conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name LIKE 'ix_%'").fetchone()[0]==6
    conn.close()

def test_redaction_workflow_preserves_original_and_audits_only_counts(admin,monkeypatch):
    from docx import Document
    import base64,json
    source=io.BytesIO();doc=Document();doc.add_paragraph('Contact Person: Priya Shah; Email: priya.test@example.com');doc.save(source)
    uploaded=admin.post('/api/documents',files={'file':('source.docx',source.getvalue(),'application/vnd.openxmlformats-officedocument.wordprocessingml.document')},data={'classification':'Internal'})
    assert uploaded.status_code==200,uploaded.text
    docid=uploaded.json()['id'];original=admin.get(f'/api/documents/{docid}/download').content
    output_stream=io.BytesIO();clean_doc=Document();clean_doc.add_paragraph('Contact Person: [REDACTED: PERSON]; Email: [REDACTED: EMAIL]');clean_doc.save(output_stream);output=output_stream.getvalue()
    report={'engine':'test-engine','entity_counts':{'PERSON':1,'EMAIL':1},'entity_total':2,'paragraphs_scanned':1,'tables_scanned':0,'table_cells_scanned':0,'headers_scanned':0,'footers_scanned':0,'embedded_images':0,'ocr_images':0,'sensitive_images':0,'redacted_images':0}
    encoded=base64.urlsafe_b64encode(json.dumps(report).encode()).decode().rstrip('=')
    def fake_redactor(path,raw,filename,fields=None):
        if path=='/analyze':
            return 200,{'content-type':'application/json'},json.dumps({'metadata':report,'findings':[{'type':'EMAIL','value':'priya.test@example.com','confidence':.99,'source':'regex','location':'body','block_id':'p0','start':35,'end':57}]}).encode()
        return 200,{'x-aegis-redaction-metadata':encoded},output
    monkeypatch.setattr(vault,'redactor_request',fake_redactor)
    analyzed=admin.post(f'/api/documents/{docid}/redaction/analyze',json={})
    assert analyzed.status_code==200,analyzed.text
    assert analyzed.json()['findings'][0]['value']!='priya.test@example.com'
    with vault.db() as conn:
        detail=conn.execute("SELECT detail FROM events WHERE action='pii_analysis' AND resource=? ORDER BY id DESC LIMIT 1",(docid,)).fetchone()['detail']
    assert 'priya.test@example.com' not in detail
    created=admin.post(f'/api/documents/{docid}/redaction/create',json={'types':['EMAIL','PERSON'],'mode':'mask','threshold':.8,'redact_images':True})
    assert created.status_code==200,created.text
    derivative=created.json()['id']
    assert admin.get(f'/api/documents/{docid}/download').content==original
    derivative_bytes=admin.get(f'/api/documents/{derivative}/download').content
    assert 'priya.test@example.com' not in '\n'.join(p.text for p in Document(io.BytesIO(derivative_bytes)).paragraphs)
    history=admin.get(f'/api/documents/{docid}/redactions')
    assert history.status_code==200 and history.json()['redactions'][0]['derivative_document_id']==derivative

def test_client_encrypted_document_cannot_be_sent_to_server_redactor(admin):
    doc=admin.post('/api/documents/client-encrypted',files={'file':('x.aegis',b'x'*32,'application/octet-stream')},data={'display_name':'private.docx','classification':'Internal'})
    assert doc.status_code==200
    result=admin.post(f"/api/documents/{doc.json()['id']}/redaction/analyze",json={})
    assert result.status_code==409

def test_encryption_key_rotation_preserves_files_and_backups(admin):
    payload=b'key rotation recovery fixture'
    doc=admin.post('/api/documents',files={'file':('rotation.txt',payload,'text/plain')},data={'classification':'Internal'}).json()['id']
    backup_name=admin.post('/api/admin/backup').json()['backup']
    result=admin.post('/api/admin/keys/rotate',data={'password':'AegisDemo!ChangeMe2026'})
    assert result.status_code==200,result.text
    assert result.json()['rotated_wrapped_keys']>=1
    assert admin.get(f'/api/documents/{doc}/download').content==payload
    assert admin.post(f'/api/admin/backups/{backup_name}/restore').status_code==200
    assert admin.get(f'/api/documents/{doc}/download').content==payload

def test_clamd_instream_protocol_clean_and_detection(monkeypatch):
    def serve(reply):
        listener=socket.socket(); listener.bind(('127.0.0.1',0)); listener.listen(1); port=listener.getsockname()[1]
        def worker():
            conn,_=listener.accept()
            with conn:
                command=b''
                while not command.endswith(b'\0'): command+=conn.recv(1)
                assert command==b'zINSTREAM\0'
                while True:
                    header=conn.recv(4)
                    if len(header)<4: break
                    size=struct.unpack('!I',header)[0]
                    if not size: break
                    remaining=size
                    while remaining:
                        data=conn.recv(remaining); remaining-=len(data)
                conn.sendall(reply)
            listener.close()
        thread=threading.Thread(target=worker); thread.start()
        return port,thread
    monkeypatch.setenv('AEGIS_CLAMD_HOST','127.0.0.1'); monkeypatch.setenv('AEGIS_CLAMAV_REQUIRED','1')
    port,thread=serve(b'stdin: OK\0'); monkeypatch.setenv('AEGIS_CLAMD_PORT',str(port))
    assert vault.malware_scan(b'clean fixture')[0] is True; thread.join(timeout=2)
    port,thread=serve(b'stdin: Eicar-Test-Signature FOUND\0'); monkeypatch.setenv('AEGIS_CLAMD_PORT',str(port))
    assert vault.malware_scan(b'test fixture')== (False,'stdin: Eicar-Test-Signature FOUND'); thread.join(timeout=2)

def test_client_encrypted_document_is_opaque_and_shareable(admin):
    ciphertext=b'\x01'*12+b'\x02'*32
    created=admin.post('/api/documents/client-encrypted',files={'file':('private.txt.aegis',ciphertext,'application/octet-stream')},data={'display_name':'private.txt','classification':'Confidential'})
    assert created.status_code==200,created.text
    doc=created.json()['id']; row=vault.get_doc(doc)
    assert row['encryption_mode']=='client' and row['wrapped_key'] is None
    assert Path(row['object_path']).read_bytes()==ciphertext
    assert admin.get(f'/api/documents/{doc}/download').content==ciphertext
    share=admin.post(f'/api/documents/{doc}/shares',data={'permissions':'view,download','hours':1}).json()
    assert admin.get(f"/api/public-shares/{share['token']}").json()['encryption_mode']=='client'
    assert admin.get(f"/share/{share['token']}/download").content==ciphertext

def zipfile_open(path):
    import zipfile
    return zipfile.ZipFile(path)
