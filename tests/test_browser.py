"""Real-browser smoke flow; skipped locally unless Playwright/browser is installed."""
import importlib.util
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import pytest

pytestmark=pytest.mark.skipif(importlib.util.find_spec('playwright') is None,reason='Install Playwright and Chromium to run browser tests')

@pytest.fixture(scope='module')
def browser_app():
    port_socket=socket.socket(); port_socket.bind(('127.0.0.1',0)); port=port_socket.getsockname()[1]; port_socket.close()
    env=os.environ.copy(); env.update({'AEGIS_DATA_DIR':tempfile.mkdtemp(prefix='aegis-browser-'),'AEGIS_SECRET':'X_H11gy68oNiB8EZXTR6qyTPZPYQgV6v4vO3g-eD_zI=','AEGIS_ADMIN_PASSWORD':'Browser-Test-Password-2026!'})
    proc=subprocess.Popen([sys.executable,'-m','uvicorn','app:app','--host','127.0.0.1','--port',str(port)],cwd=Path(__file__).resolve().parents[1],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    base=f'http://127.0.0.1:{port}'
    try:
        for _ in range(100):
            if proc.poll() is not None: raise RuntimeError('AegisVault browser test server exited')
            try: urllib.request.urlopen(base+'/api/health',timeout=0.5); break
            except Exception: time.sleep(0.1)
        else: raise RuntimeError('AegisVault browser test server did not become healthy')
        yield base
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except subprocess.TimeoutExpired: proc.kill()

def test_login_upload_version_and_mfa_ui(browser_app):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser=p.chromium.launch()
        page=browser.new_page()
        page.goto(browser_app,wait_until='networkidle')
        page.locator('input[name=username]').fill('admin')
        page.locator('input[name=password]').fill('Browser-Test-Password-2026!')
        page.get_by_role('button',name='Sign in securely').click()
        page.get_by_text('Documents',exact=True).wait_for()
        page.get_by_role('button',name='Upload document').click()
        page.locator('input[type=file]').set_input_files({'name':'browser.txt','mimeType':'text/plain','buffer':b'browser smoke test'})
        page.get_by_role('button',name='Scan & encrypt').click()
        page.locator('#documents .card').filter(has_text='browser.txt').wait_for()
        page.get_by_role('button',name='Versions').first.click()
        page.get_by_role('heading',name='Document versions').wait_for()
        assert page.get_by_text('Version 1',exact=False).count()==1
        assert page.get_by_role('button',name='MFA setup').is_visible()
        page.get_by_role('button',name='Close').click()
        page.get_by_role('button',name='＋ Upload document').click()
        page.get_by_label('File').set_input_files({'name':'private.txt','mimeType':'text/plain','buffer':b'client-side secret demo'})
        page.get_by_label('Encrypt in browser (private mode; server cannot scan)').check()
        with page.expect_download() as key_download:
            page.get_by_role('button',name='Scan & encrypt').click()
        key_download.value
        client_card=page.locator('#documents .card').filter(has_text='private.txt')
        client_card.wait_for()
        assert client_card.get_by_text('private.txt',exact=False).count()>=1
        with page.expect_download() as decrypted:
            client_card.get_by_role('button',name='↓ Download').click()
        download_path=decrypted.value.path()
        assert Path(download_path).read_bytes()==b'client-side secret demo'
        client_card.get_by_role('button',name='Share').click()
        page.get_by_role('button',name='Create secure share').click()
        page.get_by_text('Share URL (copy now; token is only shown once):',exact=False).wait_for()
        share_text=page.locator('#share-result').inner_text()
        assert 'Share URL' in share_text, page.locator('#toast').inner_text()
        shared_url=share_text.split(': ',1)[1]
        shared=browser.new_page(); shared.goto(shared_url,wait_until='networkidle')
        shared.get_by_role('button',name='Decrypt and download').wait_for()
        with shared.expect_download() as shared_file:
            shared.get_by_role('button',name='Decrypt and download').click()
        assert Path(shared_file.value.path()).read_bytes()==b'client-side secret demo'
        browser.close()
