// Progressive UI for version history; API remains the authorization boundary.
(() => {
  function removeInlineHandlers(root=document) {
    for(const el of root.querySelectorAll?.('[onclick]')||[]) {
      const code=el.getAttribute('onclick')||'';
      let m;
      if((m=code.match(/^share\('([^']+)'\)$/))) el.addEventListener('click',()=>window.share(m[1]));
      else if((m=code.match(/^downloadDoc\('([^']+)'\)$/))) { el.dataset.docId=m[1]; el.addEventListener('click',()=>window.downloadDoc(m[1])); }
      else if((m=code.match(/^revoke\('([^']+)'\)$/))) el.addEventListener('click',()=>window.revoke(m[1]));
      else if(code==='backupNow()') el.addEventListener('click',()=>window.backupNow());
      else if(code==='retentionRun()') el.addEventListener('click',()=>window.retentionRun());
      else if((m=code.match(/^resolveAlert\((\d+)\)$/))) el.addEventListener('click',()=>window.resolveAlert(Number(m[1])));
      else if((m=code.match(/^suspendUser\((\d+)\)$/))) el.addEventListener('click',()=>window.suspendUser(Number(m[1])));
      el.removeAttribute('onclick');
    }
  }
  removeInlineHandlers();
  new MutationObserver(records=>records.forEach(r=>r.addedNodes.forEach(n=>{if(n.nodeType===1){if(n.matches?.('[onclick]'))removeInlineHandlers(n.parentElement||document);else removeInlineHandlers(n)}}))).observe(document.documentElement,{childList:true,subtree:true});
  const uploadForm=document.querySelector('#upload-form');
  uploadForm?.addEventListener('submit',async event=>{
    if(!uploadForm.elements.client_encryption?.checked)return;
    event.preventDefault(); event.stopImmediatePropagation();
    const file=uploadForm.elements.file.files?.[0]; if(!file)return;
    try{
      if(file.size>10*1024*1024)throw Error('File exceeds the 10 MiB limit');
      if(!/\.(pdf|txt|md|png|jpe?g|csv|docx)$/i.test(file.name))throw Error('Choose an allowed file type');
      const plain=await file.arrayBuffer();
      const text=new TextDecoder().decode(plain);
      if(/(?:api[_-]?key|secret|token)\s*[:=]\s*[A-Za-z0-9_./+-]{12,}/i.test(text)||/(?:\d[ -]?){13,19}/.test(text))throw Error('Local DLP check blocked this synthetic sensitive pattern');
      const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt','decrypt']);
      const rawKey=new Uint8Array(await crypto.subtle.exportKey('raw',key));
      const iv=crypto.getRandomValues(new Uint8Array(12)); const ciphertext=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,plain));
      const packed=new Uint8Array(iv.length+ciphertext.length); packed.set(iv); packed.set(ciphertext,iv.length);
      const data=new FormData(); data.set('file',new Blob([packed],{type:'application/octet-stream'}),file.name+'.aegis'); data.set('display_name',file.name); data.set('classification',uploadForm.elements.classification.value);
      const saved=await api('/api/documents/client-encrypted',{method:'POST',body:data});
      const key64=btoa(String.fromCharCode(...rawKey)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
      sessionStorage.setItem(`aegis-key:${saved.id}`,key64);
      const recovery=new Blob([JSON.stringify({format:'AegisVault AES-GCM key',document_id:saved.id,name:file.name,key:key64},null,2)],{type:'application/json'});
      const a=document.createElement('a');a.href=URL.createObjectURL(recovery);a.download=`${file.name}.aegiskey.json`;a.click();URL.revokeObjectURL(a.href);
      toast('Encrypted in browser. Save the downloaded recovery key; the server cannot scan this file.'); uploadForm.reset();document.querySelector('#upload-box').hidden=true;await loadDocs();
    }catch(e){toast(e.message)}
  },true);
  const shareForm=document.querySelector('#share-form');
  shareForm?.addEventListener('submit',async event=>{
    event.preventDefault();event.stopImmediatePropagation();
    const fd=new FormData(shareForm),id=fd.get('docid');fd.delete('docid');
    try{
      const d=(await api('/api/documents')).documents.find(x=>x.id===id);
      const x=await api(`/api/documents/${id}/shares`,{method:'POST',body:fd});
      const key=sessionStorage.getItem(`aegis-key:${id}`);
      const link=d?.encryption_mode==='client'&&key?`${location.origin}/static/shared.html?token=${encodeURIComponent(x.token)}#key=${key}`:`${location.origin}${x.url}`;
      document.querySelector('#share-result').textContent=`Share URL (copy now; token is only shown once): ${link}`;toast('Secure share created');await loadShares();
    }catch(e){toast(e.message)}
  },true);
  const serverDownload=window.downloadDoc;
  window.downloadDoc=async id=>{
    try{
      const r=await fetch(`/api/documents/${encodeURIComponent(id)}/download`);if(!r.ok)throw Error((await r.json()).detail||'Download failed');
      let blob=await r.blob();const mode=r.headers.get('X-Aegis-Encryption');let filename='document';
      const disposition=r.headers.get('Content-Disposition')||'';const encoded=disposition.match(/filename\*=UTF-8''([^;]+)/);if(encoded)filename=decodeURIComponent(encoded[1]);
      if(mode==='client'){
        let key64=sessionStorage.getItem(`aegis-key:${id}`);
        if(!key64)key64=prompt('Paste the key from the downloaded .aegiskey.json recovery file');
        if(!key64)throw Error('Client encryption key is required');
        const keyBytes=Uint8Array.from(atob(key64.replace(/-/g,'+').replace(/_/g,'/')+'==='.slice((key64.length+3)%4)),c=>c.charCodeAt(0));
        const key=await crypto.subtle.importKey('raw',keyBytes,{name:'AES-GCM'},false,['decrypt']);
        const packed=new Uint8Array(await blob.arrayBuffer());blob=new Blob([await crypto.subtle.decrypt({name:'AES-GCM',iv:packed.slice(0,12)},key,packed.slice(12))]);
      }
      const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=filename;a.click();URL.revokeObjectURL(a.href);
    }catch(e){toast(e.message)}
  };
  const list = document.querySelector('#documents');
  if (!list) return;
  const decorate = () => list.querySelectorAll('.card .actions').forEach(actions => {
    actions.querySelectorAll('[data-pii-redact]').forEach(button=>{
      if(button.dataset.boundPii) return;
      button.dataset.boundPii='1';
      button.addEventListener('click',()=>openPiiReview(button.dataset.piiRedact));
    });
    if (actions.querySelector('[data-version-control]')) return;
    const source = actions.querySelector('[data-doc-id]') || actions.querySelector('[onclick*="downloadDoc"]');
    const id = source?.dataset.docId || source?.getAttribute('onclick')?.match(/downloadDoc\('([^']+)'\)/)?.[1];
    if (!id) return;
    const button = document.createElement('button');
    button.className = 'tiny'; button.textContent = 'Versions'; button.dataset.versionControl = '1';
    button.addEventListener('click', () => showVersions(id)); actions.prepend(button);
  });
  let activePiiDialog=null,activePiiId=null,activePiiAnalysis=null;
  function jsonOptions(data){return {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)}}
  function piiDialog(){
    if(activePiiDialog)return activePiiDialog;
    const d=document.createElement('dialog');d.id='pii-redaction-dialog';d.style.width='min(880px,calc(100% - 24px))';d.style.maxHeight='92vh';
    d.innerHTML='<form method="dialog"><button type="button" class="close" data-pii-close aria-label="Close PII review">×</button><h2>Review personal information</h2><p class="muted">AegisVault keeps the original unchanged and creates a separate encrypted copy. Detection can miss details, so review the result before sharing.</p><p id="pii-status" role="status" aria-live="polite">Analyzing this DOCX locally…</p><div id="pii-summary" class="panel"></div><fieldset id="pii-types"><legend>Information categories to transform</legend><div class="pii-types"></div></fieldset><div class="row"><label>Output style<select id="pii-mode"><option value="mask">Replace with [REDACTED: TYPE]</option><option value="pseudonymize">Replace with consistent synthetic values</option></select></label><label>Detection confidence <output id="pii-threshold-label">0.80</output><input id="pii-threshold" type="range" min="0.50" max="0.99" step="0.01" value="0.80"></label></div><label class="check"><input id="pii-images" type="checkbox" checked> Remove images the OCR/detectors identify as sensitive</label><p class="hint">If image redaction is off, source images stay unchanged. OCR can miss personal details; image findings and the final copy need human review.</p><label class="check"><input id="pii-reveal" type="checkbox"> Reveal detected values in this review only</label><div id="pii-findings" class="table-wrap"></div><label class="check"><input id="pii-confirm" type="checkbox"> I reviewed the findings and understand automated detection can miss personal information.</label><div class="row"><button type="button" class="secondary" data-pii-analyze>Re-analyze</button><button type="button" class="primary" data-pii-create disabled>Create a separate protected copy</button></div><button type="button" class="secondary" data-pii-close>Close</button></form>';
    document.body.append(d);activePiiDialog=d;
    d.querySelectorAll('[data-pii-close]').forEach(b=>b.addEventListener('click',()=>d.close()));
    d.querySelector('#pii-threshold').addEventListener('input',e=>d.querySelector('#pii-threshold-label').value=Number(e.target.value).toFixed(2));
    d.querySelector('[data-pii-analyze]').addEventListener('click',()=>analyzePii(true));
    d.querySelector('#pii-reveal').addEventListener('change',()=>analyzePii(true));
    d.querySelector('#pii-confirm').addEventListener('change',()=>updatePiiCreateState());
    d.querySelector('#pii-images').addEventListener('change',()=>updatePiiCreateState());
    d.querySelector('[data-pii-create]').addEventListener('click',createPiiDerivative);
    return d;
  }
  async function openPiiReview(id){
    activePiiId=id;activePiiAnalysis=null;const d=piiDialog();
    d.querySelector('#pii-status').textContent='Analyzing this DOCX locally…';
    d.querySelector('#pii-summary').replaceChildren();d.querySelector('#pii-findings').replaceChildren();
    d.querySelector('.pii-types').replaceChildren();d.querySelector('#pii-confirm').checked=false;
    d.querySelector('[data-pii-create]').disabled=true;d.showModal();await analyzePii(false);
  }
  async function analyzePii(reanalysis){
    const d=piiDialog(),status=d.querySelector('#pii-status'),threshold=Number(d.querySelector('#pii-threshold').value);
    status.textContent='Analyzing document text and embedded images…';d.querySelector('[data-pii-create]').disabled=true;
    try{
      const result=await api(`/api/documents/${encodeURIComponent(activePiiId)}/redaction/analyze`,jsonOptions({threshold,reveal_values:d.querySelector('#pii-reveal').checked}));
      activePiiAnalysis=result;renderPiiAnalysis(result);
      status.textContent=`Analysis complete: ${result.metadata.entity_total||0} text findings · ${result.metadata.sensitive_images||0} sensitive image(s) detected · ${result.metadata.ocr_images||0} image(s) OCR checked.`;
    }catch(e){status.textContent=`Analysis could not complete: ${e.message}`;activePiiAnalysis=null}
    updatePiiCreateState();
  }
  function renderPiiAnalysis(result){
    const d=piiDialog(),summary=d.querySelector('#pii-summary'),counts=result.metadata.entity_counts||{};
    summary.textContent=`${result.metadata.paragraphs_scanned||0} paragraphs · ${result.metadata.tables_scanned||0} tables · ${result.metadata.embedded_images||0} images · ${result.metadata.engine||'redaction engine'}`;
    const types=d.querySelector('.pii-types');types.replaceChildren();
    for(const [type,count] of Object.entries(counts).sort((a,b)=>a[0].localeCompare(b[0]))){
      const label=document.createElement('label');label.className='check';const box=document.createElement('input');box.type='checkbox';box.value=type;box.checked=true;box.addEventListener('change',updatePiiCreateState);label.append(box,document.createTextNode(`${type} (${count})`));types.append(label);
    }
    const table=d.querySelector('#pii-findings');table.replaceChildren();
    if(!result.findings?.length){const note=document.createElement('p');note.className='muted';note.textContent='No text findings were detected. OCR may still identify images; inspect the source and output manually.';table.append(note);return}
    const t=document.createElement('table');t.className='table';const head=document.createElement('thead');head.innerHTML='<tr><th>Type</th><th>Detected text</th><th>Location</th><th>Confidence</th></tr>';t.append(head);const body=document.createElement('tbody');
    for(const f of result.findings.slice(0,500)){const row=document.createElement('tr');for(const value of [f.type,f.value,`${f.location||'document'} · ${f.block_id||''}`,`${Math.round((f.confidence||0)*100)}%`]){const cell=document.createElement('td');cell.textContent=value;row.append(cell)}body.append(row)}
    t.append(body);table.append(t);if(result.findings.length>500){const note=document.createElement('p');note.textContent=`Showing 500 of ${result.findings.length} findings.`;table.append(note)}
  }
  function updatePiiCreateState(){
    const d=piiDialog(),selected=d.querySelectorAll('.pii-types input:checked').length;
    d.querySelector('[data-pii-create]').disabled=!activePiiAnalysis||!d.querySelector('#pii-confirm').checked||(!selected&&!d.querySelector('#pii-images').checked);
  }
  async function createPiiDerivative(){
    const d=piiDialog(),types=[...d.querySelectorAll('.pii-types input:checked')].map(x=>x.value);
    try{
      const result=await api(`/api/documents/${encodeURIComponent(activePiiId)}/redaction/create`,jsonOptions({types,mode:d.querySelector('#pii-mode').value,threshold:Number(d.querySelector('#pii-threshold').value),redact_images:d.querySelector('#pii-images').checked}));
      d.close();toast(`Created ${result.name}; the original remains unchanged.`);await loadDocs();
    }catch(e){d.querySelector('#pii-status').textContent=`Copy creation failed: ${e.message}`;toast(e.message)}
  }
  async function showVersions(id) {
    try {
      const result = await api(`/api/documents/${encodeURIComponent(id)}/versions`);
      let dialog = document.querySelector('#versions-dialog');
      if (!dialog) { dialog = document.createElement('dialog'); dialog.id = 'versions-dialog'; document.body.append(dialog); }
      dialog.replaceChildren();
      const title = document.createElement('h2'); title.textContent = 'Document versions'; dialog.append(title);
      for (const v of result.versions) {
        const row = document.createElement('p');
        const label = document.createElement('span'); label.textContent = `Version ${v.version} · ${v.size} bytes · ${new Date(v.created).toLocaleString()} · ${v.actor} `; row.append(label);
        const restore = document.createElement('button'); restore.className = 'tiny'; restore.textContent = 'Restore as current';
        restore.addEventListener('click', async () => {
          if (!confirm(`Restore version ${v.version}? This creates a new version.`)) return;
          try { await api(`/api/documents/${encodeURIComponent(id)}/versions/${v.version}/restore`, {method:'POST'}); dialog.close(); toast('Restored as a new version'); await loadDocs(); }
          catch (e) { toast(e.message); }
        }); row.append(restore); dialog.append(row);
      }
      const close = document.createElement('button'); close.className = 'secondary'; close.textContent = 'Close'; close.addEventListener('click', () => dialog.close()); dialog.append(close);
      dialog.showModal();
    } catch (e) { toast(e.message); }
  }
  new MutationObserver(decorate).observe(list, {childList:true,subtree:true}); decorate();
  const identity = document.querySelector('#identity');
  new MutationObserver(() => {
    if (!identity || identity.querySelector('[data-mfa-control]') || !identity.textContent.trim()) return;
    const button = document.createElement('button'); button.className='tiny'; button.dataset.mfaControl='1'; button.textContent='MFA setup';
    button.addEventListener('click', async () => {
      try {
        const setup=await api('/api/me/mfa/setup',{method:'POST'});
        alert(`Add this secret to your authenticator app:\n\n${setup.secret}\n\nAfter adding it, enter the current six-digit code.`);
        const code=prompt('Authenticator code'); if(!code)return;
        const body=new FormData(); body.set('code',code);
        const result=await api('/api/me/mfa/enable',{method:'POST',body});
        alert(`MFA enabled. Save these one-time recovery codes offline now:\n\n${result.recovery_codes.join('\n')}`);
      } catch(e) { toast(e.message); }
    }); identity.append(' ',button);
  }).observe(identity,{childList:true,characterData:true,subtree:true});
  const security=document.querySelector('#security');
  async function enhanceSecurity() {
    if(!security || security.querySelector('#admin-workflows')) return;
    const panel=document.createElement('div'); panel.id='admin-workflows'; panel.className='panel';
    panel.innerHTML='<h3>Administrative workflows</h3><div class="row"><label>Policy subject<select id="sim-user"></select></label><label>Document<select id="sim-doc"></select></label></div><label>Requested action<select id="sim-action"><option>view</option><option>download</option><option>share</option></select></label><button class="secondary" id="simulate-policy">Simulate access decision</button><div class="row"><label>Backup archive<select id="restore-backup"></select></label><button class="secondary" id="restore-backup-button">Validate and restore backup</button></div><button class="secondary" id="refresh-admin-data">Refresh users, documents, backups</button><button class="secondary" id="rotate-vault-keys">Rotate vault wrapping key</button><button class="secondary" id="replicate-audit">Replicate signed audit checkpoint</button><div id="admin-workflow-result" role="status" aria-live="polite"></div>';
    security.append(panel);
    const result=panel.querySelector('#admin-workflow-result');
    async function refresh(){
      try{
        const [overview,docs,backups,metrics]=await Promise.all([api('/api/admin/overview'),api('/api/documents'),api('/api/admin/backups'),api('/api/admin/metrics')]);
        const users=panel.querySelector('#sim-user'),documents=panel.querySelector('#sim-doc'),archive=panel.querySelector('#restore-backup');
        users.replaceChildren(...overview.users.map(x=>new Option(`${x.username} (${x.role})`,x.username)));
        documents.replaceChildren(...docs.documents.map(x=>new Option(`${x.name} (${x.classification})`,x.id)));
        archive.replaceChildren(...backups.backups.map(x=>new Option(`${x.name} · ${x.size} bytes`,x.name)));
        const incidents=await api('/api/admin/incidents');
        const previous=panel.querySelector('#incident-evidence'); if(previous)previous.remove();
        if(incidents.incidents.length){const wrap=document.createElement('div');wrap.id='incident-evidence';wrap.innerHTML='<h4>Incident evidence exports</h4>';for(const inc of incidents.incidents){const b=document.createElement('button');b.className='tiny';b.textContent=`Download evidence · ${inc.id}`;b.addEventListener('click',async()=>{try{const r=await fetch(`/api/admin/incidents/${encodeURIComponent(inc.id)}/evidence`,{headers:{'x-csrf-token':csrf}});if(!r.ok)throw Error('Evidence export failed');const blob=await r.blob(),a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=`incident-${inc.id}.json`;a.click();URL.revokeObjectURL(a.href)}catch(e){toast(e.message)}});wrap.append(b)}panel.append(wrap)}
        result.textContent=`Administrative data refreshed. ${metrics.object_bytes} encrypted-object bytes · ${metrics.backup_bytes} backup bytes · schema v${metrics.schema_version} · scanner ${metrics.scanner_mode}.`;
      }catch(e){result.textContent=e.message}
    }
    panel.querySelector('#refresh-admin-data').addEventListener('click',refresh);
    panel.querySelector('#simulate-policy').addEventListener('click',async()=>{try{const f=new FormData();f.set('username',panel.querySelector('#sim-user').value);f.set('docid',panel.querySelector('#sim-doc').value);f.set('action',panel.querySelector('#sim-action').value);const d=await api('/api/admin/policies/simulate',{method:'POST',body:f});result.textContent=`${d.decision.toUpperCase()}: ${d.reason} (policy v${d.policy_version})`}catch(e){result.textContent=e.message}});
    panel.querySelector('#restore-backup-button').addEventListener('click',async()=>{const name=panel.querySelector('#restore-backup').value;if(!name){result.textContent='No backup archive is available.';return}if(!confirm(`Restore ${name}? Current database will be snapshotted first.`))return;try{const d=await api(`/api/admin/backups/${encodeURIComponent(name)}/restore`,{method:'POST'});result.textContent=`Restored ${d.documents} documents. Rollback snapshot: ${d.rollback_snapshot}`}catch(e){result.textContent=e.message}});
    panel.querySelector('#rotate-vault-keys').addEventListener('click',async()=>{const password=prompt('Re-enter administrator password');if(!password)return;const totp_code=prompt('If MFA is enabled, enter the authenticator code (otherwise leave blank)')||'';if(!confirm('Rotate the active wrapping key? Previous keys remain available for backup recovery.'))return;try{const f=new FormData();f.set('password',password);f.set('totp_code',totp_code);const d=await api('/api/admin/keys/rotate',{method:'POST',body:f});result.textContent=`Rotated ${d.rotated_wrapped_keys} wrapped keys. ${d.key_versions_retained} key versions retained.`}catch(e){result.textContent=e.message}});
    panel.querySelector('#replicate-audit').addEventListener('click',async()=>{try{const d=await api('/api/admin/audit/replicate',{method:'POST'});result.textContent=`Checkpoint replicated to ${d.sink_host}.`}catch(e){result.textContent=e.message}});
    await refresh();
  }
  if(security)new MutationObserver(enhanceSecurity).observe(security,{childList:true});
})();
