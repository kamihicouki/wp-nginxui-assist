import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const { ASSIST_SITE: site, ASSIST_USER: user, ASSIST_APP_PASSWORD: password } = process.env;
const base = new URL(site);
if (base.protocol !== 'https:' || base.username || base.password || base.search || base.hash ||
    !user || user.includes(':') || !password) throw Error('HTTPS の WordPress ホーム URL と専用認証を指定してください。');
base.pathname = base.pathname.replace(/\/$/, '') + '/wp-json/wp-nginxui-assist/v1/';
const auth = 'Basic ' + Buffer.from(user + ':' + password).toString('base64');
const server = new McpServer({name:'wp-nginxui-assist', version:'0.10.0'});
function tool(name, description, inputSchema, method, path) {
  server.registerTool(name, {description, inputSchema, annotations:{readOnlyHint:method==='GET'}}, async (args) => {
    const {job,request_id,...body}=args;
    if (name==='crawl_start') body.command='start';
    const url = new URL(path.replace('{id}',job || ''),base);
    if(method==='GET') url.search=new URLSearchParams(body);
    const headers={'Authorization':auth,Accept:'application/json','Content-Type':'application/json'};
    if (request_id) headers['Idempotency-Key']=request_id;
    try {
      const res=await fetch(url,{method,headers,redirect:'error',signal:AbortSignal.timeout(75000),
        body:method==='GET'?undefined:JSON.stringify(body)});
      const text=res.ok?JSON.stringify(await res.json()):'HTTP '+res.status+' 対象・権限・設定の版を確認してください。';
      return {isError:!res.ok,content:[{type:'text',text}]};
    } catch {
      return {isError:true,content:[{type:'text',text:'応答未確認。再送前に履歴を確認してください。'}]};
    }
  });
}
const post_id=z.number().int().positive();
const target={post_id:post_id.optional(),path:z.string().regex(/^\/(?!\/)/).optional()};
const job=z.string().uuid();
tool('cache_status','稼働状況と待機件数',{},'GET','status');
tool('cache_inspect','投稿の更新対象を試算',{post_id},'GET','targets');
tool('cache_refresh','投稿 ID またはパスの一方を指定して個別更新',{...target,warm:z.boolean().default(true),request_id:z.string().uuid()},'POST','refresh');
tool('cache_verify','対象ページを取得してキャッシュ状態を確認',target,'POST','verify');
tool('cache_jobs','更新履歴と未完了の処理',{},'GET','jobs');
tool('cache_job','受付 ID で進捗確認',{job},'GET','jobs/{id}');
tool('cache_retry','失敗した処理を再試行',{job},'POST','jobs/{id}/retry');
tool('cache_rules','ルールと現在の版を取得',{},'GET','rules');
tool('cache_update_rules','現在の版を指定して更新ルールを保存',{revision:z.string().length(64),config:z.record(z.string(),z.unknown())},'PUT','rules');
tool('nginx_diagnose','対象サイトの設定を診断',{},'GET','nginx');
tool('nginx_preview','保存時間の変更案のみを確認',{minutes:z.number().int().min(1).max(1440)},'POST','nginx/preview');
tool('crawl_status','巡回の進捗と実行 ID',{},'GET','crawl');
tool('crawl_start','全削除後の巡回。force は HIT も置換',{
  request_id:z.uuidv4(),scope:z.enum(['all','popular','sitemap','paths']).default('all'),
  mode:z.enum(['missing','force']).default('missing'),paths:z.array(target.path.unwrap()).max(500).optional()
},'POST','crawl');
tool('crawl_control','指定した巡回を一時停止・再開・中止',{
  request_id:z.uuidv4(),run:z.uuidv4(),command:z.enum(['pause','resume','cancel'])
},'POST','crawl');
await server.connect(new StdioServerTransport());
