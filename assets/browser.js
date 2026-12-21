(() => {
    const api = async (step, args={}) => {
        const res = await fetch(ajaxurl, {method:'POST',body:new URLSearchParams({action:'wpctl_browser',_ajax_nonce:wpctlBrowser.nonce,step,...args})});
        const json = await res.json();
        if (!json.success) throw Error(json.data || '権限と接続を確認してください');
        return json.data;
    };
    const read = async (path,publicView=true,inspect=false) => {
        const url = new URL(path,location.origin);
        if (url.origin !== location.origin || (url.search && !(inspect && /^\?(v|ver)=[A-Za-z0-9._-]+$/.test(url.search))) || url.hash || !path.startsWith('/')) throw Error('公開パスを確認してください');
        const headers=publicView?{'X-WPCTL-View':'public'}:{};
        // 診断ではブラウザに保存された古い応答ヘッダーを再利用しない。
        if(inspect) headers['Cache-Control']='';
        const r = await fetch(url,{headers,cache:inspect?'no-store':'default',redirect:'manual',mode:'same-origin'});
        const data = await r.arrayBuffer();
        if(inspect) {
            const html=new TextDecoder().decode(data);
            const digest=await crypto.subtle.digest('SHA-256',data);
            const hash=Array.from(new Uint8Array(digest),x=>x.toString(16).padStart(2,'0')).join('').slice(0,12);
            const title=(html.match(/<title[^>]*>([^<]*)<\/title>/i)||[])[1]||'';
            return [r.status,r.headers.get('X-WPCTL-Cache'),hash,title.slice(0,80),html.includes('id="wpadminbar"')?'管理バーあり':'管理バーなし'].join(' ');
        }
        return r.status===200 ? (r.headers.get('X-WPCTL-Cache') || 'ヘッダーなし') : 'HTTP '+r.status;
    };
    const verify = document.querySelector('#wpctl-verify');
    const inspect=document.querySelector('#wpctl-read');
    if(inspect) inspect.onclick=async()=>{
        const path=document.querySelector('#wpctl-path').value,out=document.querySelector('#wpctl-report');
        out.textContent='確認中…';
        try {
            const page=await read(path,true,true), next=await read(path,true,true), logged=await read(path,false,true);
            out.textContent='公開 '+page+' ／ '+next+' ／ ログイン中 '+logged;
        } catch(e) {out.textContent=e.message;}
    };
    if (verify) verify.onclick = async () => {
        const out=document.querySelector('#wpctl-report'), path=document.querySelector('#wpctl-path').value;
        verify.disabled=true;
        try {
            out.textContent='未認証での拒否と、更新後の応答を確認しています…';
            await api('verify',{path});
            const first=await read(path), second=await read(path);
            const result='未認証 401 ／ 更新後 '+first+' → '+second;
            if (first!=='MISS' || second!=='HIT') throw Error(result);
            await api('enable',{path});
            out.textContent='検証成功。'+result;
        } catch (e) {out.textContent='検証未完了。'+e.message;}
        finally {verify.disabled=false;}
    };
    const run=async () => {
        const jobs=await api('queue');
        for (const job of jobs) {
            let status='';
            try {
                const first=await read(job.path);
                if (await read(job.path)==='HIT') status=first;
            } finally {await api('done',{generation:job.generation,status});}
        }
        return jobs.length;
    };
    if (wpctlBrowser.active) {
        let pending=false,again=false;
        const refresh=async()=>{
            if(document.hidden) return;
            if(pending) {again=true;return;}
            pending=true;
            try {
                for(let pass=0;pass<5;pass++) {
                    again=false;
                    if(!await run() && !again) break;
                }
            } catch(e) {console.warn('キャッシュの更新待ちです');}
            finally {pending=false;if(again) setTimeout(refresh,500);}
        };
        refresh();
        document.addEventListener('visibilitychange',refresh);
        const afterSave=()=>{refresh();setTimeout(refresh,3500);};
        if (window.jQuery) jQuery(document).on('ajaxComplete',(_,xhr,options)=>{
            if(typeof options.data==='string' && /action=(inline-save|editpost|save-post)/.test(options.data)) afterSave();
        });
        if (window.wp?.data?.subscribe) {
            let saving=false;
            wp.data.subscribe(()=>{
                const editor=wp.data.select('core/editor');
                if(!editor?.isSavingPost) return;
                const was=saving;
                saving=editor.isSavingPost();
                if(was && !saving) afterSave();
            });
        }
    }
})();
