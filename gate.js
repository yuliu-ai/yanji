'use strict';
(()=>{
  const $=name=>document.getElementById(name)
  const utf8=new TextEncoder(), decode=new TextDecoder()
  const pass=$('password'), btn=$('submit'), help=$('feedback')
  const un64=s=>Uint8Array.from(atob(s),ch=>ch.charCodeAt(0))
  const aes=(raw,actions)=>crypto.subtle.importKey('raw',raw,'AES-GCM',false,actions)
  const open=(key,parts,context)=>crypto.subtle.decrypt(
    {name:'AES-GCM',iv:parts.subarray(0,12),additionalData:utf8.encode(context),tagLength:128},
    key,parts.subarray(12))
  async function fetchBytes(url,cache){
    const res=await fetch(url,{cache,credentials:'omit',referrerPolicy:'no-referrer'})
    if(!res.ok)throw new Error('unavailable')
    return new Uint8Array(await res.arrayBuffer())
  }
  async function unlock(text){
    const packet=await fetchBytes('./access.bin','no-store')
    const seed=await crypto.subtle.importKey('raw',utf8.encode(text),'PBKDF2',false,['deriveKey'])
    const wrapper=await crypto.subtle.deriveKey(
      {name:'PBKDF2',hash:'SHA-256',iterations:800000,salt:packet.slice(0,16)},
      seed,{name:'AES-GCM',length:256},false,['decrypt'])
    const vault=JSON.parse(decode.decode(await open(wrapper,packet.slice(16),'yanji:v1:access')))
    const readKey=await aes(un64(vault.content),['decrypt'])
    const recordKey=await aes(un64(vault.records),['encrypt','decrypt'])
    async function bytes(name){
      const id=vault.files[name]
      if(!id)throw new Error('missing resource')
      const packet=await fetchBytes('./files/'+id+'.bin','default')
      return open(readKey,packet,'yanji:v1:file:'+id)
    }
    async function textAsset(name){
      const data=new Response(await bytes(name))
      return new Response(data.body.pipeThrough(new DecompressionStream('gzip'))).text()
    }
    const context='yanji:v1:local'
    const local={
      async read(buffer){
        return JSON.parse(decode.decode(await open(recordKey,new Uint8Array(buffer),context)))
      },
      async wrap(data){
        const iv=crypto.getRandomValues(new Uint8Array(12))
        const sealed=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:utf8.encode(context)},recordKey,utf8.encode(JSON.stringify(data)))
        const packed=new Uint8Array(iv.byteLength+sealed.byteLength)
        packed.set(iv);packed.set(new Uint8Array(sealed),12)
        return packed.buffer
      }
    }
    return {bytes,text:textAsset,local}
  }
  $('reveal').onclick=()=>{
    const show=pass.type==='password'
    pass.type=show?'text':'password'
    $('reveal').setAttribute('aria-pressed',String(show))
    $('reveal').setAttribute('aria-label',show?'隐藏密码':'显示密码')
  }
  pass.oninput=()=>{help.textContent=''}
  $('unlock').onsubmit=async e=>{
    e.preventDefault()
    if(btn.disabled)return
    help.textContent=''
    if(!globalThis.crypto?.subtle||!globalThis.DecompressionStream){
      help.textContent='请在新版浏览器中通过 HTTPS 打开此页。'
      return
    }
    pass.readOnly=true;btn.disabled=true;btn.textContent='正在解锁…'
    let authenticated=false
    try{
      const scope=await unlock(pass.value.trim())
      authenticated=true
      pass.value='';pass.type='password'
      btn.textContent='正在载入工作台…'
      const code=await scope.text('runtime')
      const src=URL.createObjectURL(new Blob([code],{type:'text/javascript'}))
      try{
        const app=await import(src)
        await app.start(scope)
      }finally{URL.revokeObjectURL(src)}
      $('gate').hidden=true
      $('work').hidden=false
      btn.textContent='已解锁'
    }catch(error){
      const message=error.name==='OperationError'&&!authenticated?'密码不正确，请重新输入。':
        error.name==='OperationError'?'此设备的本地记录无法解密，原记录已保留。':
        error.name==='SecurityError'?'请允许此网站使用浏览器存储。':'加载失败，请检查网络连接后重试。'
      help.textContent=message
      pass.readOnly=false;btn.disabled=false;btn.textContent='解锁工作台';pass.focus();pass.select()
    }
  }
  window.addEventListener('pagehide',()=>{$('work').hidden=true;pass.value=''})
  window.addEventListener('pageshow',ev=>{if(ev.persisted)location.reload()})
})()

