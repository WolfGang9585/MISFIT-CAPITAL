// OG Vault — EVERYTHING (zero-dependency Node)
const http=require('http'), https=require('https'), fs=require('fs'), path=require('path'), url=require('url'), crypto=require('crypto'), querystring=require('querystring');

const PORT=process.env.PORT||5000, HOST='0.0.0.0';
const ADMIN_PASSWORD=process.env.ADMIN_PASSWORD||'changeme'; // used also to sign sessions
const STRIPE_WEBHOOK_SECRET=process.env.(readConfig().STRIPE_WEBHOOK_SECRET||STRIPE_WEBHOOK_SECRET||''); // whsec_...
const DISCORD_CLIENT_ID=process.env.(readConfig().DISCORD_CLIENT_ID||DISCORD_CLIENT_ID||'');
const DISCORD_CLIENT_SECRET=process.env.(readConfig().DISCORD_CLIENT_SECRET||DISCORD_CLIENT_SECRET||'');
const DISCORD_REDIRECT_URI=process.env.(readConfig().DISCORD_REDIRECT_URI||DISCORD_REDIRECT_URI||''); // e.g. https://og-vault.onrender.com/auth/callback

// simple JSON storage
const DATA=path.join(__dirname,'data'); if(!fs.existsSync(DATA)) fs.mkdirSync(DATA,{recursive:true});
const USERS=path.join(DATA,'users.json'); if(!fs.existsSync(USERS)) fs.writeFileSync(USERS, JSON.stringify({}), 'utf8');  // { discordId: {username, points} }
const REDEEMS=path.join(DATA,'redeems.json');

// --- runtime config stored on disk (avoids env variables) ---
const CONFIG_FILE = path.join(DATA, 'config.json');
function readConfig(){
  try { return JSON.parse(fs.readFileSync(CONFIG_FILE,'utf8')); } catch(e){ return {}; }
}
function writeConfig(cfg){
  fs.writeFileSync(CONFIG_FILE, JSON.stringify(cfg,null,2), 'utf8');
}
 if(!fs.existsSync(REDEEMS)) fs.writeFileSync(REDEEMS, JSON.stringify([]), 'utf8'); // [{id,userId,item,cost,status}]
const REFERRALS=path.join(DATA,'referrals.json'); if(!fs.existsSync(REFERRALS)) fs.writeFileSync(REFERRALS, JSON.stringify({}), 'utf8'); // { userId: count }

const read=fp=>JSON.parse(fs.readFileSync(fp,'utf8')|| (fp.endsWith('.json')?'{}':'[]'));
const write=(fp, obj)=>fs.writeFileSync(fp, JSON.stringify(obj,null,2),'utf8');

function send(res,code,data,h={}){
  const body=typeof data==='string'?data:JSON.stringify(data);
  res.writeHead(code,{ 'Content-Type': typeof data==='string'?'text/plain':'application/json', ...h }); res.end(body);
}
function serveStatic(req,res){
  let p=url.parse(req.url).pathname; if(p==='/') p='/front-end.html';
  const f=path.join(__dirname,p); if(!f.startsWith(__dirname)) return send(res,403,'Forbidden');
  fs.readFile(f,(e,c)=>{
    if(e) return send(res,404,'Not found');
    const map={'.html':'text/html','.js':'application/javascript','.css':'text/css','.json':'application/json','.png':'image/png'};
    res.writeHead(200,{'Content-Type': map[path.extname(f)]||'application/octet-stream'}); res.end(c);
  });
}

// --- sessions (HMAC-signed cookie) ---
function signSession(payloadObj){
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto.createHmac('sha256', ADMIN_PASSWORD).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}
function verifySession(token){
  if(!token) return null;
  const [payload, sig] = token.split('.'); if(!payload||!sig) return null;
  const exp = crypto.createHmac('sha256', ADMIN_PASSWORD).update(payload).digest('base64url');
  if(exp!==sig) return null;
  try { return JSON.parse(Buffer.from(payload,'base64url').toString('utf8')); } catch { return null; }
}
function parseCookies(req){
  const h=req.headers.cookie||''; const out={}; h.split(';').forEach(kv=>{ const i=kv.indexOf('='); if(i>0){ out[kv.slice(0,i).trim()]=decodeURIComponent(kv.slice(i+1)); } }); return out;
}

// --- Stripe webhook signature ---
function verifyStripeSignature(raw, sig, whsec){
  if(!whsec) return { ok:false, msg:'No STRIPE_WEBHOOK_SECRET set' };
  if(!sig) return { ok:false, msg:'Missing Stripe-Signature' };
  const parts=Object.fromEntries(sig.split(',').map(p=>p.trim().split('=')));
  if(!parts.t||!parts.v1) return { ok:false, msg:'Malformed signature header' };
  const expected=crypto.createHmac('sha256', whsec).update(`${parts.t}.${raw}`,'utf8').digest('hex');
  const ok=(parts.v1.length===expected.length)&&crypto.timingSafeEqual(Buffer.from(parts.v1),Buffer.from(expected));
  return { ok, msg: ok?'ok':'signature mismatch' };
}

// --- Discord OAuth helpers ---
function discordAuthorizeURL(state){
  const q=querystring.stringify({
    client_id: DISCORD_CLIENT_ID,
    redirect_uri: DISCORD_REDIRECT_URI,
    response_type: 'code',
    scope: 'identify',
    state
  });
  return `https://discord.com/api/oauth2/authorize?${q}`;
}
function httpsPost(hostname, path, data, headers={}){
  return new Promise((resolve,reject)=>{
    const body=querystring.stringify(data);
    const req=https.request({hostname, path, method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded','Content-Length':Buffer.byteLength(body),...headers}}, res=>{
      let d=''; res.on('data',c=>d+=c); res.on('end',()=> resolve({status:res.statusCode, body:d}));
    });
    req.on('error',reject); req.write(body); req.end();
  });
}
function httpsGetJSON(urlStr, headers={}){
  return new Promise((resolve,reject)=>{
    const u = new URL(urlStr);
    const req=https.request({hostname:u.hostname, path:u.pathname+u.search, method:'GET', headers}, res=>{
      let d=''; res.on('data',c=>d+=c); res.on('end',()=>{ try{ resolve(JSON.parse(d)); }catch(e){ reject(e); } });
    });
    req.on('error',reject); req.end();
  });
}

const server=http.createServer((req,res)=>{
  const u=url.parse(req.url,true); const p=u.pathname;

  // health
  if(req.method==='GET' && p==='/health') return send(res,200,{ok:true});

  // webhook: Stripe
  if(req.method==='POST' && p==='/webhook'){
    let raw=''; req.on('data',c=>raw+=c); req.on('end',()=>{
      const v=verifyStripeSignature(raw, req.headers['stripe-signature'], STRIPE_WEBHOOK_SECRET);
      if(!v.ok) return send(res,400,{error:'bad signature', detail:v.msg});
      let event; try{ event=JSON.parse(raw);}catch{ return send(res,400,{error:'bad json'}); }
      if(event.type==='checkout.session.completed'){
        const s=event.data&&event.data.object||{};
        const discord = (s.client_reference_id) || (s.metadata && (s.metadata.discord || s.metadata.user)) || s.customer_email || 'unknown';
        const add = Math.floor((s.amount_total||0)/100);
        const users=read(USERS); const id=discord;
        if(!users[id]) users[id]={ username: discord, points:0 };
        users[id].points = (users[id].points||0) + add; write(USERS, users);
      }
      return send(res,200,{received:true});
    }); return;
  }

  // AUTH: Discord login
  if(req.method==='GET' && p==='/auth/login'){
    const state = crypto.randomBytes(16).toString('hex');
    res.writeHead(302, { Location: discordAuthorizeURL(state) });
    res.end(); return;
  }

  // create Checkout Session (Stripe) — body: { amount_cents }
  if(req.method==='POST' && p==='/create-checkout'){
    let me=verifySession(parseCookies(req).ov_sess||''); if(!me) return send(res,401,{error:'login required'});
    if(!(readConfig().STRIPE_SECRET_KEY||'')) return send(res,500,{error:'STRIPE_SECRET_KEY not set'});
    let d=''; req.on('data',c=>d+=c); req.on('end',()=>{
      let b={}; try{ b=JSON.parse(d||'{}'); }catch{};
      const amt = Number(b.amount_cents||0);
      if(!amt || amt<50) return send(res,400,{error:'invalid amount'});
      const params = new URLSearchParams();
      params.set('mode','payment');
      params.set('success_url', `https://${req.headers.host}/front-end.html?paid=1`);
      params.set('cancel_url', `https://${req.headers.host}/topup.html?canceled=1`);
      params.append('line_items[0][price_data][currency]','usd');
      params.append('line_items[0][price_data][product_data][name]','OG Vault Points Top-Up');
      params.append('line_items[0][price_data][unit_amount]', String(amt));
      params.append('line_items[0][quantity]','1');
      params.append('client_reference_id', me.username || me.id || 'unknown');
      params.append('payment_intent_data[metadata][discord]', me.username || me.id || 'unknown');
      const opts = { method:'POST', headers:{
        'Authorization': 'Bearer '+(readConfig().STRIPE_SECRET_KEY||''),
        'Content-Type':'application/x-www-form-urlencoded'
      }};
      const rq = https.request({hostname:'api.stripe.com', path:'/v1/checkout/sessions', method:'POST', headers:opts.headers}, rr=>{
        let dd=''; rr.on('data',c=>dd+=c); rr.on('end',()=>{
          try{ const j=JSON.parse(dd); if(j.url) return send(res,200,{url:j.url}); }catch(e){}
          return send(res,500,{error:'stripe_error', raw:dd});
        });
      });
      rq.on('error', e=> send(res,500,{error:'stripe_error', detail:String(e)}));
      rq.write(params.toString()); rq.end();
    });
    return;
  }
  if(req.method==='GET' && p==='/auth/callback'){
    const code=u.query.code, state=u.query.state;
    if(!code || !DISCORD_CLIENT_ID || !DISCORD_CLIENT_SECRET || !DISCORD_REDIRECT_URI){
      res.writeHead(302,{Location:'/front-end.html?auth=error'}); return res.end();
    }
    httpsPost('discord.com','/api/oauth2/token',{
      client_id: DISCORD_CLIENT_ID,
      client_secret: DISCORD_CLIENT_SECRET,
      grant_type: 'authorization_code',
      code,
      redirect_uri: DISCORD_REDIRECT_URI
    }).then(async r=>{
      let tok; try{ tok=JSON.parse(r.body);}catch{}
      if(!tok || !tok.access_token){ res.writeHead(302,{Location:'/front-end.html?auth=error'}); return res.end(); }
      const me = await httpsGetJSON('https://discord.com/api/users/@me', { Authorization: `Bearer ${tok.access_token}` });
      const users=read(USERS);
      const id=me.id, username=`${me.username}#${me.discriminator||'0000'}`;
      if(!users[id]) users[id]={ username, points:0 };
      else users[id].username=username;
      write(USERS, users);
      const sess = signSession({ id, username, ts: Date.now() });
      res.writeHead(302, { 'Set-Cookie': `ov_sess=${encodeURIComponent(sess)}; Path=/; HttpOnly; SameSite=Lax`, Location: '/front-end.html' });
      res.end();
    }).catch(e=>{ res.writeHead(302,{Location:'/front-end.html?auth=error'}); res.end(); });
    return;
  }
  if(req.method==='POST' && p==='/auth/logout'){
    res.writeHead(200, { 'Set-Cookie': 'ov_sess=; Path=/; Max-Age=0' }); return res.end(JSON.stringify({ok:true}));
  }

  // API: me
  if(req.method==='GET' && p==='/api/me'){
    const me=verifySession(parseCookies(req).ov_sess||''); return send(res,200,{ user: me||null });
  }

  // API: points, redeems
  if(req.method==='GET' && /^\/api\/points\/[^/]+$/.test(p)){
    const userId=decodeURIComponent(p.split('/').pop()); const users=read(USERS);
    const entry = users[userId] || { username: userId, points:0 };
    return send(res,200,{ id:userId, username: entry.username, points: entry.points||0 });
  }
  if(req.method==='GET' && p==='/api/leaderboard'){
    const users=read(USERS);
    const arr=Object.entries(users).map(([id,u])=>({id,username:u.username,points:u.points||0})).sort((a,b)=>b.points-a.points).slice(0,20);
    return send(res,200,arr);
  }
  if(req.method==='POST' && p==='/api/redeem'){
    let me=verifySession(parseCookies(req).ov_sess||''); if(!me) return send(res,401,{error:'login required'});
    let d=''; req.on('data',c=>d+=c); req.on('end',()=>{
      let b={}; try{ b=JSON.parse(d||'{}'); }catch{}
      const item=b.item, cost=Number(b.cost||0);
      const users=read(USERS); const u=users[me.id]||(users[me.id]={username:me.username,points:0});
      if(!item || !cost) return send(res,400,{error:'missing item/cost'});
      if((u.points||0) < cost) return send(res,400,{error:'insufficient points', points:u.points||0});
      u.points -= cost; write(USERS, users);
      const list=read(REDEEMS); const id=Date.now().toString();
      list.unshift({id,userId:me.id,username:me.username,item,cost,ts:Date.now(),status:'Pending'}); write(REDEEMS, list);
      return send(res,200,{success:true, id, balance:u.points});
    });
    return;
  }
  if(req.method==='GET' && p==='/api/my-redeems'){
    let me=verifySession(parseCookies(req).ov_sess||''); if(!me) return send(res,401,{error:'login required'});
    const list=read(REDEEMS).filter(r=>r.userId===me.id); return send(res,200,list);
  }

  // ADMIN
  if(req.method==='POST' && p==='/admin/credit'){
    const pass=req.headers['x-admin-pass']; if(pass!==ADMIN_PASSWORD) return send(res,403,{error:'unauthorized'});
    let d=''; req.on('data',c=>d+=c); req.on('end',()=>{
      let b={}; try{ b=JSON.parse(d||'{}'); }catch{};
      const { userId, amount } = b||{}; if(!userId||!amount) return send(res,400,{error:'missing userId/amount'});
      const users=read(USERS); if(!users[userId]) users[userId]={ username:userId, points:0 };
      users[userId].points = (users[userId].points||0) + Number(amount); write(USERS, users);
      return send(res,200,{success:true, userId, points: users[userId].points});
    }); return;
  }
  if(req.method==='POST' && /^\/admin\/redeems\/[^/]+\/fulfill$/.test(p)){
    const pass=req.headers['x-admin-pass']; if(pass!==ADMIN_PASSWORD) return send(res,403,{error:'unauthorized'});
    const id=req.url.split('/')[3]; const list=read(REDEEMS); const i=list.findIndex(r=> r.id===id);
    if(i===-1) return send(res,404,{error:'not found'});
    list[i].status='Fulfilled'; write(REDEEMS, list); return send(res,200,{success:true});
  }


    if(req.method==='POST' && p==='/admin/setup'){
    const pass=req.headers['x-admin-pass']; if(pass!==ADMIN_PASSWORD) return send(res,403,'Unauthorized');
    let d=''; req.on('data',c=>d+=c); req.on('end',()=>{
      const obj={}; d.split('&').forEach(kv=>{const [k,v]=(kv.split('=')); obj[decodeURIComponent(k)]=decodeURIComponent((v||'').replace(/\+/g,' '));});
      writeConfig({
        STRIPE_SECRET_KEY: obj.STRIPE_SECRET_KEY||'',
        STRIPE_WEBHOOK_SECRET: obj.STRIPE_WEBHOOK_SECRET||'',
        DISCORD_CLIENT_ID: obj.DISCORD_CLIENT_ID||'',
        DISCORD_CLIENT_SECRET: obj.DISCORD_CLIENT_SECRET||'',
        DISCORD_REDIRECT_URI: obj.DISCORD_REDIRECT_URI||''
      });
      send(res,200,'Saved.'); 
    }); return;
  }


  // Admin setup UI (web form) — password field required
  if(req.method==='GET' && p==='/admin/setup'){
    const cfg=readConfig();
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>OG Vault Setup</title>
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <style>body{font-family:system-ui;background:#000;color:#eee;padding:20px}input{width:100%;padding:8px;margin:6px 0;background:#0b0b0b;color:#eee;border:1px solid #333;border-radius:8px}button{padding:10px 14px;border-radius:10px;border:1px solid #2a2a2a;color:#111;background:linear-gradient(90deg,#39FF14,#BC13FE);font-weight:700;cursor:pointer}</style>
    </head><body><h1>OG Vault — Setup</h1>
    <form method="post" action="/admin/setup">
      <label>Admin Password</label><input name="ADMIN_PASSWORD" type="password" value="${ADMIN_PASSWORD}" required>
      <label>Stripe Secret Key (sk_...)</label><input name="STRIPE_SECRET_KEY" value="${cfg.STRIPE_SECRET_KEY||''}">
      <label>Stripe Webhook Secret (whsec_...)</label><input name="STRIPE_WEBHOOK_SECRET" value="${cfg.STRIPE_WEBHOOK_SECRET||''}">
      <label>Discord Client ID</label><input name="DISCORD_CLIENT_ID" value="${cfg.DISCORD_CLIENT_ID||''}">
      <label>Discord Client Secret</label><input name="DISCORD_CLIENT_SECRET" value="${cfg.DISCORD_CLIENT_SECRET||''}">
      <label>Discord Redirect URI</label><input name="DISCORD_REDIRECT_URI" value="${cfg.DISCORD_REDIRECT_URI||''}" placeholder="https://<your-url>/auth/callback">
      <button type="submit">Save</button>
    </form>
    </body></html>`;
    res.writeHead(200,{'Content-Type':'text/html'}); res.end(html); return;
  }
  if(req.method==='POST' && p==='/admin/setup'){
    let d=''; req.on('data',c=>d+=c); req.on('end',()=>{
      const obj={}; d.split('&').forEach(kv=>{const [k,v]=(kv.split('=')); obj[decodeURIComponent(k)]=decodeURIComponent((v||'').replace(/\+/g,' '));});
      if(obj.ADMIN_PASSWORD!==ADMIN_PASSWORD) return send(res,403,'Wrong admin password');
      writeConfig({
        STRIPE_SECRET_KEY: obj.STRIPE_SECRET_KEY||'',
        STRIPE_WEBHOOK_SECRET: obj.STRIPE_WEBHOOK_SECRET||'',
        DISCORD_CLIENT_ID: obj.DISCORD_CLIENT_ID||'',
        DISCORD_CLIENT_SECRET: obj.DISCORD_CLIENT_SECRET||'',
        DISCORD_REDIRECT_URI: obj.DISCORD_REDIRECT_URI||''
      });
      send(res,200,'Saved.');
    }); return;
  }

  // static files
  return serveStatic(req,res);
});

server.listen(PORT,HOST,()=>console.log(`OG Vault EVERYTHING on http://${HOST}:${PORT}`));
