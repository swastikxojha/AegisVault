(() => {
  const status=document.querySelector('#share-status'),button=document.querySelector('#download-shared');
  const token=new URLSearchParams(location.search).get('token');
  const key64=new URLSearchParams(location.hash.slice(1)).get('key');
  if(!token){status.textContent='This share link is missing its token.';return;}
  let metadata;
  fetch(`/api/public-shares/${encodeURIComponent(token)}`).then(async r=>{const x=await r.json();if(!r.ok)throw Error(x.detail||'Share unavailable');metadata=x;status.textContent=`${x.name} · ${x.encryption_mode==='client'?'client-encrypted':'server-encrypted'}`;if(!x.download_allowed)throw Error('The owner did not permit downloads.');if(x.encryption_mode==='client'&&!key64)throw Error('Decryption key missing. Ask the owner for the full secure share link.');button.hidden=false;}).catch(e=>{status.textContent=e.message});
  button.addEventListener('click',async()=>{
    button.disabled=true;
    try{
      const r=await fetch(`/share/${encodeURIComponent(token)}/download`);if(!r.ok){const data=await r.json().catch(()=>({}));throw Error(data.detail||'Download failed')}
      let blob=await r.blob();
      if(metadata.encryption_mode==='client'){
        const normalized=key64.replace(/-/g,'+').replace(/_/g,'/');const padded=normalized+'='.repeat((4-normalized.length%4)%4);const raw=Uint8Array.from(atob(padded),c=>c.charCodeAt(0));
        const key=await crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},false,['decrypt']);const packed=new Uint8Array(await blob.arrayBuffer());
        blob=new Blob([await crypto.subtle.decrypt({name:'AES-GCM',iv:packed.slice(0,12)},key,packed.slice(12))]);
      }
      const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=metadata.name;a.click();URL.revokeObjectURL(a.href);status.textContent='Decrypted download started.';
    }catch(e){status.textContent=e.message}finally{button.disabled=false}
  });
})();
