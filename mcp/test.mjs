import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
const client=new Client({name:'smoke',version:'1'});
const transport=new StdioClientTransport({command:process.execPath,args:['server.mjs'],env:process.env});
await client.connect(transport);
try {
 const names=(await client.listTools()).tools.map(t=>t.name);
 assert.equal(names.length,14);
 assert(!names.some(n=>/apply|restore|token/.test(n)));
 const call=async(name,args={},fail=false)=>{
   const result=await client.callTool({name,arguments:args});
   assert.equal(!!result.isError,fail,name+' '+(result.isError?result.content[0].text:''));
   console.log('PASS',name,fail?'rejected':'ok');
   if(!fail)return JSON.parse(result.content[0].text);
 };
 await call('cache_status');
 const rules=await call('cache_rules');
 await call('cache_jobs');
 if (process.env.ASSIST_FIXTURE==='isolated' && new URL(process.env.ASSIST_SITE).hostname==='localhost'){
   await call('cache_inspect',{post_id:1});
   await call('cache_refresh',{path:'//example.test',request_id:randomUUID()},true);
   const args={post_id:1,request_id:randomUUID()};
   const response=await call('cache_refresh',args);
   assert.equal((await call('cache_refresh',args)).job,response.job);
   await call('cache_job',{job:response.job});
   await call('cache_update_rules',rules);
   await call('cache_update_rules',{...rules,revision:'0'.repeat(64)},true);
 }
} finally {await client.close();}
