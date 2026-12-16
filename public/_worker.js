const J=(d,s=200,h={})=>new Response(JSON.stringify(d),{status:s,headers:{"content-type":"application/json",...h}});
const enc=new TextEncoder(),hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join(""),rnd=()=>hex(crypto.getRandomValues(new Uint8Array(24)));
async function hp(p,salt){const k=await crypto.subtle.importKey("raw",enc.encode(p),"PBKDF2",false,["deriveBits"]);return hex(await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:enc.encode(salt),iterations:10000},k,256))}
const pub=u=>({name:u.name,handle:u.handle,photo:u.photo||""});
const tok=req=>((req.headers.get("cookie")||"").match(/gs=([a-f0-9]+)/)||[])[1];
const ck=(t,age)=>`gs=${t}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${age}`;
async function start(env,h){const t=rnd();await env.DB.prepare("INSERT INTO sessions VALUES(?1,?2,?3)").bind(t,h,Date.now()+2592e6).run();return ck(t,2592000)}
const hd=s=>String(s||"").replace(/^@/,"").trim().toLowerCase();
const jpg=s=>!s||s.startsWith("data:image/jpeg;base64,");
export default{async fetch(req,env){
const p=new URL(req.url).pathname;
if(!p.startsWith("/api/"))return env.ASSETS.fetch(req);
try{
const b=req.method==="POST"?await req.json().catch(()=>({})):{};
if(p==="/api/signup"&&req.method==="POST"){
const h=hd(b.login),n=String(b.name||"").trim().slice(0,30),pw=String(b.password||"");
if(!/^[a-z0-9_.]{3,20}$/.test(h)||pw.length<4||!n)return J({error:"Dados inválidos."},400);
if(await env.DB.prepare("SELECT 1 FROM users WHERE handle=?1").bind(h).first())return J({error:"Esse login já existe."},409);
const salt=rnd();await env.DB.prepare("INSERT INTO users(handle,name,salt,hash,photo,created) VALUES(?1,?2,?3,?4,'',?5)").bind(h,n,salt,await hp(pw,salt),Date.now()).run();
return J(pub({name:n,handle:h}),200,{"set-cookie":await start(env,h)})}
if(p==="/api/login"&&req.method==="POST"){
const h=hd(b.login),r=await env.DB.prepare("SELECT * FROM users WHERE handle=?1").bind(h).first();
if(!r||r.hash!==await hp(String(b.password||""),r.salt))return J({error:"Login ou senha incorretos."},401);
return J(pub(r),200,{"set-cookie":await start(env,h)})}
if(p==="/api/logout"){const t=tok(req);if(t)await env.DB.prepare("DELETE FROM sessions WHERE token=?1").bind(t).run();return J({ok:1},200,{"set-cookie":ck("",0)})}
const t=tok(req),U=t&&await env.DB.prepare("SELECT u.* FROM sessions s JOIN users u ON u.handle=s.handle WHERE s.token=?1 AND s.exp>?2").bind(t,Date.now()).first();
if(!U)return J({error:"Faça login."},401);
if(p==="/api/me")return J(pub(U));
if(p==="/api/profile"&&req.method==="POST"){
const n=b.name===undefined?U.name:String(b.name).trim().slice(0,30),ph=b.photo===undefined?U.photo:String(b.photo);
if(!n||ph.length>120000||!jpg(ph))return J({error:"Dados inválidos."},400);
await env.DB.prepare("UPDATE users SET name=?1,photo=?2 WHERE handle=?3").bind(n,ph,U.handle).run();return J(pub({name:n,handle:U.handle,photo:ph}))}
if(p==="/api/posts"&&req.method==="GET"){
const {results}=await env.DB.prepare("SELECT p.id,p.type,p.tag,p.title,p.body,p.cover,p.ts,u.name,u.handle,u.photo FROM posts p JOIN users u ON u.handle=p.handle ORDER BY p.ts DESC LIMIT 60").all();
return J(results.map(r=>({...r,body:JSON.parse(r.body)})))}
if(p==="/api/posts"&&req.method==="POST"){
const ty=b.type==="thread"?"thread":"curto",ti=ty==="thread"?String(b.title||"").trim().slice(0,100):"",tx=String(b.body||"").trim().slice(0,ty==="thread"?3000:280),cv=String(b.cover||"");
if(!tx||(ty==="thread"&&!ti)||cv.length>200000||!jpg(cv))return J({error:"Dados inválidos."},400);
const l=await env.DB.prepare("SELECT MAX(ts) t FROM posts WHERE handle=?1").bind(U.handle).first();
if(l&&l.t>Date.now()-5000)return J({error:"Calma, espere uns segundos."},429);
const body=tx.split(/\n\s*\n/).map(s=>s.trim()).filter(Boolean);
await env.DB.prepare("INSERT INTO posts(handle,type,tag,title,body,cover,ts) VALUES(?1,?2,?3,?4,?5,?6,?7)").bind(U.handle,ty,String(b.tag||"Local").slice(0,20),ti,JSON.stringify(body),cv,Date.now()).run();
return J({ok:1})}
return J({error:"Não encontrado."},404)
}catch(e){return J({error:"Erro no servidor."},500)}
}}
