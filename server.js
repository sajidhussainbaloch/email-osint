const express = require('express');
const dns = require('dns').promises;
const axios = require('axios');
const crypto = require('crypto');
const path = require('path');
const app = express();
const PORT = 3000;
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const http = axios.create({timeout:8000,validateStatus:()=>true,maxRedirects:3,headers:{'User-Agent':'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125.0.0.0 Safari/537.36','Accept':'application/json, text/html, */*','Accept-Language':'en-US,en;q=0.9'}});

class EvidenceGraph {
  constructor(target){this.target=target;this.nodes=new Map();this.edges=[];this.findings=[];this.timeline=[];this.locations=[];this.images=[];}
  addNode(type,value,source,data={}){
    const id=type+':'+value;
    if(this.nodes.has(id)){const e=this.nodes.get(id);e.sources.push({source,timestamp:new Date().toISOString()});e.confidence=Math.min(99,e.confidence+(data.confidenceBoost||5));return e;}
    const node={id,type,value,sources:[{source,timestamp:new Date().toISOString()}],confidence:data.initialConfidence||50,evidence:data.evidence||[],firstSeen:new Date().toISOString(),lastSeen:new Date().toISOString(),data:data.extra||{}};
    this.nodes.set(id,node);return node;
  }
  addEdge(from,to,relation,data={}){this.edges.push({from,to,relation,...data});}
  addFinding(f){this.findings.push({...f,timestamp:new Date().toISOString()});}
  addTimeline(p,a,d,t){this.timeline.push({platform:p,action:a,detail:d,timestamp:t});}
  addLocation(s,l,t='person',c=null){this.locations.push({source:s,location:l,type:t,coords:c});}
  addImage(s,u,h){this.images.push({source:s,url:u,hash:h});}
  toJSON(){return{target:this.target,nodes:[...this.nodes.values()],edges:this.edges,findings:this.findings,timeline:this.timeline.sort((a,b)=>new Date(b.timestamp)-new Date(a.timestamp)),locations:this.locations,images:this.images,summary:this.getSummary()};}
  getSummary(){
    const n=[...this.nodes.values()];
    const acc=n.filter(x=>x.type==='account');
    const br=this.findings.filter(f=>f.type==='breach').length;
    return{accountsFound:acc.length,locationsFound:this.locations.length,imagesFound:this.images.length,timelineEntries:this.timeline.length,breaches:br,overallConfidence:n.length?Math.round(n.reduce((a,x)=>a+x.confidence,0)/n.length):0,
      riskLevel:br>3?'critical':br>1?'high':br>0?'medium':'low'};
  }
}

const PROV={'gmail.com':{n:'Gmail',co:'Google',c:'USA',t:'Free',hq:'Mountain View, CA'},'yahoo.com':{n:'Yahoo',co:'Yahoo',c:'USA',t:'Free',hq:'Sunnyvale, CA'},'outlook.com':{n:'Outlook',co:'Microsoft',c:'USA',t:'Free',hq:'Redmond, WA'},'hotmail.com':{n:'Hotmail',co:'Microsoft',c:'USA',t:'Free',hq:'Redmond, WA'},'protonmail.com':{n:'ProtonMail',co:'Proton',c:'Switzerland',t:'Encrypted',hq:'Geneva'},'proton.me':{n:'Proton Mail',co:'Proton',c:'Switzerland',t:'Encrypted',hq:'Geneva'},'icloud.com':{n:'iCloud',co:'Apple',c:'USA',t:'Free',hq:'Cupertino, CA'},'zoho.com':{n:'Zoho',co:'Zoho',c:'India',t:'Free',hq:'Chennai'},'yandex.com':{n:'Yandex',co:'Yandex',c:'Russia',t:'Free',hq:'Moscow'},'gmx.com':{n:'GMX',co:'GMX',c:'Germany',t:'Free',hq:'Dusseldorf'},'tutanota.com':{n:'Tutanota',co:'Tutanota',c:'Germany',t:'Encrypted',hq:'Hanover'},'fastmail.com':{n:'Fastmail',co:'Fastmail',c:'Australia',t:'Paid',hq:'Melbourne'},'hushmail.com':{n:'Hushmail',co:'Hush',c:'Canada',t:'Encrypted',hq:'Vancouver'},'qq.com':{n:'QQ Mail',co:'Tencent',c:'China',t:'Free',hq:'Shenzhen'},'163.com':{n:'163 Mail',co:'NetEase',c:'China',t:'Free',hq:'Hangzhou'},'mail.ru':{n:'Mail.ru',co:'VK',c:'Russia',t:'Free',hq:'Moscow'},'aol.com':{n:'AOL',co:'AOL',c:'USA',t:'Free',hq:'New York'},'live.com':{n:'Live',co:'Microsoft',c:'USA',t:'Free',hq:'Redmond, WA'}};

const DISPOSABLE=new Set(['guerrillamail.com','tempmail.com','throwaway.email','temp-mail.org','10minutemail.com','mailinator.com','yopmail.com','sharklasers.com','dispostable.com','trashmail.com','fakeinbox.com','getnada.com','emailondeck.com','33mail.com','maildrop.cc','spamgourmet.com','jetable.org','crazymailing.com','devnullmail.com','fakemailz.com','burnermail.io','tmail.io','tmpmail.net']);

const FLAGS={'USA':'\u{1F1FA}\u{1F1F8}','UK':'\u{1F1EC}\u{1F1E7}','Germany':'\u{1F1E9}\u{1F1EA}','France':'\u{1F1EB}\u{1F1F7}','Japan':'\u{1F1EF}\u{1F1F5}','Russia':'\u{1F1F7}\u{1F1FA}','India':'\u{1F1EE}\u{1F1F3}','Australia':'\u{1F1E6}\u{1F1FA}','Canada':'\u{1F1E8}\u{1F1E6}','Brazil':'\u{1F1E7}\u{1F1F7}','Switzerland':'\u{1F1E8}\u{1F1ED}','Netherlands':'\u{1F1F3}\u{1F1F1}','Italy':'\u{1F1EE}\u{1F1F9}','Spain':'\u{1F1EA}\u{1F1F8}','Sweden':'\u{1F1F8}\u{1F1EA}','Israel':'\u{1F1EE}\u{1F1F1}','South Korea':'\u{1F1F0}\u{1F1F7}','China':'\u{1F1E8}\u{1F1F3}','Mexico':'\u{1F1F2}\u{1F1FD}','Argentina':'\u{1F1E6}\u{1F1F7}','South Africa':'\u{1F1FF}\u{1F1E6}','Nigeria':'\u{1F1F3}\u{1F1EC}','UAE':'\u{1F1E6}\u{1F1EA}','Pakistan':'\u{1F1F5}\u{1F1F0}','Turkey':'\u{1F1F9}\u{1F1F7}','Ireland':'\u{1F1EE}\u{1F1EA}','Poland':'\u{1F1F5}\u{1F1F1}'};

function localPart(email){return email.split('@')[0];}
function usernameVariations(lp){
  const base=[lp,lp.replace(/[._-]/g,''),lp.replace(/[0-9]+$/g,''),lp.split(/[._-]/)[0]];
  return[...new Set(base)].filter(v=>v.length>=3);
}

// ══════════════════════════════════════════════════════════════════════
// SOCIAL MEDIA ADAPTERS
// ══════════════════════════════════════════════════════════════════════

const adapters=[
{name:'GitHub',check:async(email,graph)=>{
  try{
    const r=await http.get('https://api.github.com/search/users?q='+encodeURIComponent(email)+'+in:email');
    if(!r.data?.items?.length)return{found:false};
    const u=r.data.items[0];
    const p=await http.get('https://api.github.com/users/'+u.login);
    const d=p.data||{};
    let lastActive=d.updated_at;
    try{const ev=await http.get('https://api.github.com/users/'+u.login+'/events/public?per_page=1');if(ev.data?.length)lastActive=ev.data[0].created_at;}catch(e){}
    let stars=0;
    try{const rp=await http.get('https://api.github.com/users/'+u.login+'/repos?sort=stars&per_page=100');if(rp.data)stars=rp.data.reduce((a,x)=>a+(x.stargazers_count||0),0);}catch(e){}
    return{found:true,confidence:98,evidence:['Email found in GitHub user search API','Public profile confirmed'],data:{platform:'GitHub',profileUrl:u.html_url,username:u.login,displayName:d.name,avatar:u.avatar_url,bio:d.bio,location:d.location,website:d.blog,company:d.company,followers:d.followers,following:d.following,stars,repos:d.public_repos,created:d.created_at,lastActive}};
  }catch(e){return{found:false};}
}},

{name:'Gravatar',check:async(email,graph)=>{
  try{
    const hash=crypto.createHash('md5').update(email.trim().toLowerCase()).digest('hex');
    const r=await http.get('https://www.gravatar.com/'+hash+'.json');
    if(!r.data?.entry?.length)return{found:false};
    const e=r.data.entry[0];
    return{found:true,confidence:95,evidence:['Gravatar profile exists for email hash','Profile data publicly available'],data:{platform:'Gravatar',profileUrl:e.profileUrl,displayName:e.displayName,avatar:'https://www.gravatar.com/avatar/'+hash+'?s=200',location:e.currentLocation,bio:e.aboutMe,accounts:e.accounts?.map(a=>({service:a.shortname,url:a.url}))||[],hash}};
  }catch(e){return{found:false};}
}},

{name:'GitLab',check:async(email,graph)=>{
  try{
    const r=await http.get('https://gitlab.com/api/v4/users?email='+encodeURIComponent(email));
    if(!r.data?.length)return{found:false};
    const u=r.data[0];
    return{found:true,confidence:92,evidence:['Email found in GitLab user search API'],data:{platform:'GitLab',profileUrl:u.web_url,username:u.username,displayName:u.name,avatar:u.avatar_url,bio:u.bio,location:u.location,repos:u.projects_count,followers:u.followers,created:u.created_at,lastActive:u.last_activity_on}};
  }catch(e){return{found:false};}
}},

{name:'Keybase',check:async(email,graph)=>{
  try{
    const r=await http.get('https://keybase.io/_/api/1.0/user/lookup.json?email='+encodeURIComponent(email));
    if(!r.data?.them?.length)return{found:false};
    const u=r.data.them[0];
    return{found:true,confidence:90,evidence:['Email linked to Keybase identity','Cryptographic identity proofs available'],data:{platform:'Keybase',profileUrl:'https://keybase.io/'+u.basics?.username,username:u.basics?.username,proofs:Object.keys(u.proofs?.social||{}),deviceCount:u.devices?.length,created:u.basics?.created}};
  }catch(e){return{found:false};}
}},

{name:'Spotify',check:async(email,graph)=>{
  try{
    const r=await http.get('https://spclient.wg.spotify.com/signup/public/v1/account?validate=1&email='+encodeURIComponent(email));
    if(r.data?.status===20)return{found:true,confidence:75,evidence:['Spotify signup validation confirmed email registration'],data:{platform:'Spotify',note:'Registered on Spotify',country:r.data?.country}};
  }catch(e){}
  return{found:false};
}},

{name:'Instagram',check:async(email,graph)=>{
  try{
    const r=await http.post('https://www.instagram.com/accounts/account_recovery_send_email/','email='+encodeURIComponent(email),{headers:{'Content-Type':'application/x-www-form-urlencoded'}});
    if(r.status===200){const body=typeof r.data==='string'?r.data:'';if(!body.includes('Sorry, your email was not found')&&!body.includes('error'))return{found:true,confidence:70,evidence:['Instagram password reset confirmed email'],data:{platform:'Instagram',note:'Email is registered'}};}
  }catch(e){}
  return{found:false};
}},

{name:'Twitter/X',check:async(email,graph)=>{
  try{
    const r=await http.get('https://api.x.com/i/users/email_available.json?email='+encodeURIComponent(email));
    if(r.data?.taken===true)return{found:true,confidence:72,evidence:['Twitter email availability API confirmed'],data:{platform:'Twitter/X',note:'Registered',suggestedUsername:r.data?.suggested_username}};
  }catch(e){}
  return{found:false};
}},

{name:'LinkedIn',check:async(email,graph)=>{
  try{
    const r=await http.post('https://www.linkedin.com/uas/password/reset','email='+encodeURIComponent(email),{headers:{'Content-Type':'application/x-www-form-urlencoded'}});
    if(r.status===200){const body=typeof r.data==='string'?r.data:'';if(!body.includes('not find an account'))return{found:true,confidence:68,evidence:['LinkedIn password reset confirmed'],data:{platform:'LinkedIn',note:'Email is registered'}};}
  }catch(e){}
  return{found:false};
}},

{name:'Twitch',check:async(email,graph)=>{
  try{
    const r=await http.post('https://passport.twitch.tv/forget_password','email='+encodeURIComponent(email)+'&client_id=kimne78kx3ncx6brgo4mv6wki5h1ko',{headers:{'Content-Type':'application/x-www-form-urlencoded'}});
    if(r.status===200)return{found:true,confidence:65,evidence:['Twitch password reset confirmed'],data:{platform:'Twitch',note:'Registered'}};
  }catch(e){}
  return{found:false};
}},

{name:'Discord',check:async(email,graph)=>{
  try{
    const r=await http.post('https://discord.com/api/v9/auth/forget',JSON.stringify({email}),{headers:{'Content-Type':'application/json'}});
    if(r.status===200||r.status===204)return{found:true,confidence:65,evidence:['Discord account recovery confirmed'],data:{platform:'Discord',note:'Registered'}};
  }catch(e){}
  return{found:false};
}},

{name:'TikTok',check:async(email,graph)=>{
  try{
    const r=await http.post('https://www.tiktok.com/passport/web/user/change-password/send-code/','email='+encodeURIComponent(email),{headers:{'Content-Type':'application/x-www-form-urlencoded'}});
    if(r.status===200&&r.data?.status_code===0)return{found:true,confidence:60,evidence:['TikTok password reset confirmed'],data:{platform:'TikTok',note:'Registered'}};
  }catch(e){}
  return{found:false};
}},

{name:'Pinterest',check:async(email,graph)=>{
  try{
    const r=await http.get('https://www.pinterest.com/resource/EmailExistsResource/get/?source_url=%2F&data='+encodeURIComponent(JSON.stringify({options:{email}})));
    if(r.data?.resource_response?.data===true)return{found:true,confidence:70,evidence:['Pinterest email exists API confirmed'],data:{platform:'Pinterest',note:'Email is registered'}};
  }catch(e){}
  return{found:false};
}},

{name:'Reddit',check:async(email,graph)=>{
  try{
    const u=localPart(email).replace(/[._-]/g,'');
    const r=await http.get('https://www.reddit.com/user/'+u+'/about.json');
    if(r.status===200&&r.data?.data?.name){const d=r.data.data;return{found:true,confidence:55,evidence:['Username derived from email local part','Reddit profile exists'],data:{platform:'Reddit',profileUrl:'https://reddit.com/user/'+d.name,username:d.name,karma:(d.link_karma||0)+(d.comment_karma||0),created:d.created_utc?new Date(d.created_utc*1000).toISOString():null,note:'Username-only match'}};}
  }catch(e){}
  return{found:false};
}},

{name:'Medium',check:async(email,graph)=>{
  try{
    const r=await http.get('https://medium.com/@'+localPart(email));
    if(r.status===200&&!r.data?.includes('PAGE NOT FOUND'))return{found:true,confidence:45,evidence:['Username URL returned content'],data:{platform:'Medium',profileUrl:'https://medium.com/@'+localPart(email),note:'Username-only match'}};
  }catch(e){}
  return{found:false};
}},

{name:'Dev.to',check:async(email,graph)=>{
  try{
    const r=await http.get('https://dev.to/'+localPart(email));
    if(r.status===200)return{found:true,confidence:45,evidence:['Username URL returned 200'],data:{platform:'Dev.to',profileUrl:'https://dev.to/'+localPart(email),note:'Username-only match'}};
  }catch(e){}
  return{found:false};
}},

{name:'Hacker News',check:async(email,graph)=>{
  try{
    const r=await http.get('https://hacker-news.firebaseio.com/v0/user/'+localPart(email)+'.json');
    if(r.data?.id)return{found:true,confidence:50,evidence:['HN user ID exists'],data:{platform:'Hacker News',profileUrl:'https://news.ycombinator.com/user?id='+r.data.id,username:r.data.id,karma:r.data.karma,created:r.data.created?new Date(r.data.created*1000).toISOString():null,note:'Username-only match'}};
  }catch(e){}
  return{found:false};
}},

{name:'Stack Overflow',check:async(email,graph)=>{
  try{
    const r=await http.get('https://api.stackexchange.com/2.3/users?order=desc&sort=reputation&inname='+localPart(email)+'&site=stackoverflow');
    if(r.data?.items?.length){const u=r.data.items[0];return{found:true,confidence:50,evidence:['StackOverflow user with matching name'],data:{platform:'Stack Overflow',profileUrl:u.link,username:u.display_name,reputation:u.reputation,badges:u.badge_counts,created:u.creation_date?new Date(u.creation_date*1000).toISOString():null,note:'Name-only match'}};}
  }catch(e){}
  return{found:false};
}},

{name:'Docker Hub',check:async(email,graph)=>{
  try{
    const r=await http.get('https://hub.docker.com/v2/users/'+localPart(email)+'/');
    if(r.status===200&&r.data?.username)return{found:true,confidence:50,evidence:['Docker Hub username exists'],data:{platform:'Docker Hub',profileUrl:'https://hub.docker.com/u/'+r.data.username,username:r.data.username,memberSince:r.data.member_since,note:'Username-only match'}};
  }catch(e){}
  return{found:false};
}},

{name:'Telegram',check:async(email,graph)=>{
  try{
    const r=await http.get('https://t.me/'+localPart(email));
    if(r.status===200&&r.data?.includes('tgme_page_title'))return{found:true,confidence:45,evidence:['Telegram username URL has a profile'],data:{platform:'Telegram',profileUrl:'https://t.me/'+localPart(email),note:'Username-only match'}};
  }catch(e){}
  return{found:false};
}},

{name:'Steam',check:async(email,graph)=>{
  try{
    const r=await http.get('https://steamcommunity.com/id/'+localPart(email));
    if(r.status===200&&r.data?.includes('persona_name'))return{found:true,confidence:40,evidence:['Steam profile URL returned content'],data:{platform:'Steam',profileUrl:'https://steamcommunity.com/id/'+localPart(email),note:'Username-only match'}};
  }catch(e){}
  return{found:false};
}},

{name:'Vimeo',check:async(email,graph)=>{
  try{
    const r=await http.get('https://vimeo.com/'+localPart(email));
    if(r.status===200&&!r.data?.includes('Page not found'))return{found:true,confidence:40,evidence:['Vimeo profile URL returned content'],data:{platform:'Vimeo',profileUrl:'https://vimeo.com/'+localPart(email),note:'Username-only match'}};
  }catch(e){}
  return{found:false};
}},

{name:'npm',check:async(email,graph)=>{
  try{
    const r=await http.get('https://registry.npmjs.org/-/v1/search?text=email:'+encodeURIComponent(email)+'&size=1');
    if(r.data?.objects?.length)return{found:true,confidence:80,evidence:['npm package found with this email'],data:{platform:'npm',note:'Published npm packages with this email'}};
  }catch(e){}
  return{found:false};
}},

{name:'Gravatar Hash',check:async(email,graph)=>{
  try{
    const hash=crypto.createHash('md5').update(email.trim().toLowerCase()).digest('hex');
    const r=await http.head('https://www.gravatar.com/avatar/'+hash+'?d=404');
    if(r.status===200){graph?.addImage?.('Gravatar','https://www.gravatar.com/avatar/'+hash+'?s=200',hash);return{found:true,confidence:85,evidence:['Gravatar avatar exists for this email hash'],data:{platform:'Gravatar (avatar)',avatar:'https://www.gravatar.com/avatar/'+hash+'?s=200',hash}};}
  }catch(e){}
  return{found:false};
}}
];

// ══════════════════════════════════════════════════════════════════════
// USERNAME PIVOT ADAPTERS (called when we find a username)
// ══════════════════════════════════════════════════════════════════════

async function pivotUsername(username,graph){
  const variations=usernameVariations(username);
  const pivotAdapters=[
    {name:'GitHub',fn:async(u)=>{const r=await http.get('https://api.github.com/users/'+u);if(r.status===200&&r.data?.login)return{found:true,data:{platform:'GitHub',profileUrl:r.data.html_url,username:r.data.login,displayName:r.data.name,avatar:r.data.avatar_url,bio:r.data.bio,followers:r.data.followers,repos:r.data.public_repos}};return{found:false};}},
    {name:'Twitter/X',fn:async(u)=>{const r=await http.get('https://api.x.com/1.1/users/show.json?screen_name='+u);if(r.status===200&&r.data?.screen_name)return{found:true,data:{platform:'Twitter/X',profileUrl:'https://x.com/'+u,username:r.data.screen_name,displayName:r.data.name,followers:r.data.followers_count,following:r.data.friends_count,tweets:r.data.statuses_count,created:r.data.created_at}};return{found:false};}},
    {name:'Reddit',fn:async(u)=>{const r=await http.get('https://www.reddit.com/user/'+u+'/about.json');if(r.status===200&&r.data?.data?.name)return{found:true,data:{platform:'Reddit',profileUrl:'https://reddit.com/user/'+u,username:r.data.data.name,karma:(r.data.data.link_karma||0)+(r.data.data.comment_karma||0)}};return{found:false};}},
    {name:'LinkedIn',fn:async(u)=>{const r=await http.get('https://www.linkedin.com/in/'+u);if(r.status===200&&r.data?.includes('LinkedIn'))return{found:true,data:{platform:'LinkedIn',profileUrl:'https://www.linkedin.com/in/'+u,note:'Public profile exists'}};return{found:false};}},
    {name:'YouTube',fn:async(u)=>{const r=await http.get('https://www.youtube.com/@'+u);if(r.status===200&&!r.data?.includes('is not available'))return{found:true,data:{platform:'YouTube',profileUrl:'https://www.youtube.com/@'+u,note:'Channel exists'}};return{found:false};}},
    {name:'TikTok',fn:async(u)=>{const r=await http.get('https://www.tiktok.com/@'+u);if(r.status===200&&r.data?.includes('userCard'))return{found:true,data:{platform:'TikTok',profileUrl:'https://www.tiktok.com/@'+u,note:'Profile exists'}};return{found:false};}},
    {name:'Instagram',fn:async(u)=>{const r=await http.get('https://www.instagram.com/'+u+'/');if(r.status===200&&r.data?.includes('additionalDataScheme'))return{found:true,data:{platform:'Instagram',profileUrl:'https://www.instagram.com/'+u+'/',note:'Profile exists'}};return{found:false};}},
    {name:'Twitch',fn:async(u)=>{const r=await http.get('https://api.twitch.tv/helix/users?login='+u);if(r.data?.data?.length)return{found:true,data:{platform:'Twitch',profileUrl:'https://twitch.tv/'+u,username:r.data.data[0].display_name,displayName:r.data.data[0].description,avatar:r.data.data[0].profile_image_url,followers:r.data.data[0].view_count}};return{found:false};}},
    {name:'Mastodon/Fediverse',fn:async(u)=>{const r=await http.get('https://'+u+'.mastodon.social/@'+u);if(r.status===200)return{found:true,data:{platform:'Mastodon',profileUrl:'https://'+u+'.mastodon.social/@'+u,note:'Profile exists on mastodon.social'}};return{found:false};}},
    {name:'Hacker News',fn:async(u)=>{const r=await http.get('https://hacker-news.firebaseio.com/v0/user/'+u+'.json');if(r.data?.id)return{found:true,data:{platform:'Hacker News',profileUrl:'https://news.ycombinator.com/user?id='+u,username:r.data.id,karma:r.data.karma}};return{found:false};}}
  ];
  for(const v of variations){
    const results=await Promise.allSettled(pivotAdapters.map(a=>a.fn(v).catch(()=>({found:false}))));
    for(let i=0;i<results.length;i++){
      const res=results[i].status==='fulfilled'?results[i].value:{found:false};
      if(res.found){
        const node=graph.addNode('account',res.data.platform+':'+v,'pivot:{'+username+'}',{initialConfidence:60,evidence:['Found via username pivot from '+username],extra:res.data});
        graph.addEdge('username:'+username,'account:'+res.data.platform+':'+v,'pivot_match');
      }
    }
  }
}

// ══════════════════════════════════════════════════════════════════════
// INFRASTRUCTURE: DNS, IP, WHOIS, Certs, Breach
// ══════════════════════════════════════════════════════════════════════

async function dohQuery(domain,type){
  const providers=[
    'https://cloudflare-dns.com/dns-query?name='+encodeURIComponent(domain)+'&type='+type,
    'https://dns.google/resolve?name='+encodeURIComponent(domain)+'&type='+type
  ];
  for(const url of providers){
    try{
      const r=await http.get(url,{headers:{'Accept':'application/dns-json'}});
      if(r.data?.Answer||r.data?.Authority)return r.data;
    }catch(e){}
  }
  return null;
}

function parseDohAnswers(data,type){
  if(!data)return[];
  const all=[...(data.Answer||[]),...(data.Authority||[])];
  return all.filter(a=>a.type===type).map(a=>a.data);
}

async function lookupDNS(domain,graph){
  const res={mx:[],a:[],ns:[],txt:[],soa:null};

  // MX records (type 15)
  const mxData=await dohQuery(domain,15);
  const mxRecords=parseDohAnswers(mxData,15);
  res.mx=mxRecords.map(r=>{
    const parts=r.split(' ');
    return{priority:parseInt(parts[0])||10,exchange:parts[1]||r};
  }).sort((a,b)=>a.priority-b.priority);

  // A records (type 1)
  const aData=await dohQuery(domain,1);
  const aRecords=parseDohAnswers(aData,1);
  res.a=aRecords.filter(r=>/^\d+\.\d+\.\d+\.\d+$/.test(r));

  // NS records (type 2)
  const nsData=await dohQuery(domain,2);
  const nsRecords=parseDohAnswers(nsData,2);
  res.ns=nsRecords.map(r=>r.replace(/\.$/,''));

  // TXT records (type 16)
  const txtData=await dohQuery(domain,16);
  const txtRecords=parseDohAnswers(txtData,16);
  res.txt=txtRecords.map(r=>r.replace(/^"|"$/g,''));

  // SOA record (type 6)
  const soaData=await dohQuery(domain,6);
  const soaRecords=parseDohAnswers(soaData,6);
  if(soaRecords.length){
    const parts=soaRecords[0].split(' ');
    res.soa={nsname:parts[0],rname:parts[1],serial:parseInt(parts[2])||0};
  }

  if(res.txt){
    const spf=res.txt.find(t=>t.startsWith('v=spf1'));
    if(spf){res.spf={record:spf,analysis:analyzeSPF(spf)};}
    const dmarc=await dohQuery('_dmarc.'+domain,16);
    const dmarcRecords=parseDohAnswers(dmarc,16);
    const dmarcRec=dmarcRecords.map(r=>r.replace(/^"|"$/g,'')).find(t=>t.startsWith('v=DMARC1'));
    if(dmarcRec){res.dmarc={record:dmarcRec,analysis:analyzeDMARC(dmarcRec)};}
  }
  return res;
}

async function resolve4DoH(name){
  try{
    const r=await http.get('https://cloudflare-dns.com/dns-query?name='+encodeURIComponent(name)+'&type=A',{headers:{'Accept':'application/dns-json'}});
    if(r.data?.Answer)return r.data.Answer.filter(a=>a.type===1).map(a=>a.data);
  }catch(e){}
  try{
    const r=await http.get('https://dns.google/resolve?name='+encodeURIComponent(name)+'&type=A');
    if(r.data?.Answer)return r.data.Answer.filter(a=>a.type===1).map(a=>a.data);
  }catch(e){}
  return null;
}

function analyzeSPF(record){
  const issues=[];
  if(record.includes('+all'))issues.push({level:'critical',message:'+all: allows ANY sender - spoofing risk'});
  else if(record.includes('~all'))issues.push({level:'warning',message:'~all: soft fail - spoofing partially possible'});
  else if(record.includes('-all'))issues.push({level:'good',message:'-all: hard fail - properly configured'});
  else if(record.includes('?all'))issues.push({level:'warning',message:'?all: neutral - no protection'});
  const hasIncludes=record.includes('include:');
  return{record,issues,hasIncludes,directives:record.split(' ').filter(s=>!s.startsWith('v=spf1'))};
}

function analyzeDMARC(record){
  const policy=record.match(/p=(\w+)/)?.[1]||'none';
  const pct=record.match(/pct=(\d+)/)?.[1]||'100';
  const rua=record.match(/rua=([^;]+)/)?.[1]||null;
  const issues=[];
  if(policy==='none')issues.push({level:'warning',message:'p=none: monitoring only, no enforcement'});
  if(policy==='quarantine')issues.push({level:'info',message:'p=quarantine: suspicious emails quarantined'});
  if(policy==='reject')issues.push({level:'good',message:'p=reject: best practice, spoofed emails rejected'});
  if(!rua)issues.push({level:'info',message:'No aggregate reporting (rua) configured'});
  return{policy,pct:pct+'%',rua,issues};
}

async function lookupWHOIS(domain,graph){
  try{
    const r=await http.get('https://rdap.org/domain/'+domain);
    if(r.status!==200)return null;
    const d=r.data;
    const registrar=d.entities?.find(e=>e.roles?.includes('registrar'));
    const nameservers=d.nameservers?.map(n=>n.ldhName)||[];
    const statuses=d.status||[];
    const events=d.events?.map(e=>({action:e.eventAction,date:e.eventDate}))||[];
    return{domainRegistrar:registrar?.vcardArray?.[1]?.find(v=>v[0]==='fn')?.[3]||null,nameservers,statuses,events,created:events.find(e=>e.action==='registration')?.date||null,expires:events.find(e=>e.action==='expiration')?.date||null,updated:events.find(e=>e.action==='last changed')?.date||null};
  }catch(e){return null;}
}

async function lookupCerts(email,graph){
  try{
    const domain=email.split('@')[1];
    const r=await http.get('https://crt.sh/?q='+encodeURIComponent(domain)+'&output=json');
    if(!Array.isArray(r.data))return[];
    const unique=new Map();
    r.data.forEach(c=>{
      const name=c.common_name||'';
      if(!unique.has(name)||new Date(c.not_after)>new Date(unique.get(name).not_after)){
        unique.set(name,{name,issuer:c.issuer_name,not_before:c.not_before,not_after:c.not_after});
      }
    });
    return[...unique.values()].slice(0,20);
  }catch(e){return[];}
}

async function checkBreach(email,graph){
  const results=[];
  try{
    const r=await http.get('https://haveibeenpwned.com/unifiedsearch/'+encodeURIComponent(email),{headers:{'hibp-api-key':'','User-Agent':'EmailOSINT/2.0'}});
    if(r.data?.Breaches?.length){
      for(const b of r.data.Breaches){
        results.push({breach:b.Name,domain:b.Domain,dataClasses:b.DataClasses,count:b.PwnCount,verified:b.IsVerified,date:b.BreachDate});
        graph?.addFinding?.({type:'breach',severity:b.PwnCount>10000000?'critical':b.PwnCount>1000000?'high':'medium',detail:b.Name+' exposed '+b.DataClasses.join(', '),date:b.BreachDate});
      }
    }
  }catch(e){}
  try{
    const r=await http.get('https://passwordsapi.azurewebsites.net/v3/breachedaccount/'+encodeURIComponent(email)+'?truncateResponse=false');
    if(r.status===200&&Array.isArray(r.data)){
      for(const b of r.data){
        if(!results.find(x=>x.breach===b.Name)){
          results.push({breach:b.Name,domain:b.Domain,dataClasses:b.DataClasses,count:b.PwnCount,verified:b.IsVerified,date:b.BreachDate});
          graph?.addFinding?.({type:'breach',severity:b.PwnCount>10000000?'critical':b.PwnCount>1000000?'high':'medium',detail:b.Name+' exposed '+b.DataClasses.join(', '),date:b.BreachDate});
        }
      }
    }
  }catch(e){}
  return results;
}

async function geolocateIP(ip){
  try{
    const r=await http.get('http://ip-api.com/json/'+ip+'?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,proxy,hosting,query');
    if(r.data?.status==='success')return r.data;
  }catch(e){}
  return null;
}

// ══════════════════════════════════════════════════════════════════════
// CORRELATION ENGINE
// ══════════════════════════════════════════════════════════════════════

function correlateLocations(graph){
  const locs=graph.locations;
  if(locs.length<2)return null;
  const counts={};
  locs.forEach(l=>{const k=l.location;if(k)counts[k]=(counts[k]||0)+1;});
  const sorted=Object.entries(counts).sort((a,b)=>b[1]-a[1]);
  if(sorted.length>0){
    return{consensus:sorted[0][0],sources:sorted[0][1],all:sorted};
  }
  return null;
}

function correlateTimeline(graph){
  const entries=graph.timeline;
  if(!entries.length)return null;
  const earliest=entries.reduce((min,e)=>e.timestamp<min?e.timestamp:min,entries[0].timestamp);
  const latest=entries.reduce((max,e)=>e.timestamp>max?e.timestamp:max,entries[0].timestamp);
  const platforms=entries.map(e=>e.platform);
  return{earliest,latest,spanDays:Math.round((new Date(latest)-new Date(earliest))/(1000*60*60*24)),platforms};
}

function generateIdentityCluster(graph){
  const nodes=[...graph.nodes.values()];
  const accounts=nodes.filter(n=>n.type==='account');
  const locations=graph.locations;
  const images=graph.images;
  const cluster={accounts:accounts.length,platforms:[],locations:correlateLocations(graph),timeline:correlateTimeline(graph),images:images.length,breaches:graph.findings.filter(f=>f.type==='breach').length,confidence:graph.getSummary().overallConfidence};
  accounts.forEach(a=>{
    const d=a.data||{};
    cluster.platforms.push({name:a.value.split(':')[0],username:d.username||null,displayName:d.displayName||null,url:d.profileUrl||null,followers:d.followers||null,confidence:a.confidence});
  });
  return cluster;
}

// ══════════════════════════════════════════════════════════════════════
// OSINT FRAMEWORK TOOLS
// ══════════════════════════════════════════════════════════════════════

const OSINT_CATEGORIES=[
  {name:'Email OSINT',icon:'\u{2709}\u{FE0F}',tools:[
    {name:'Have I Been Pwned',url:'https://haveibeenpwned.com/account/{email}',description:'Breach history check'},
    {name:'Hunter.io',url:'https://hunter.io/email-verifier/{email}',description:'Email verification & company finder'},
    {name:'EmailRep',url:'https://emailrep.io/{email}',description:'Email reputation analysis'},
    {name:'That One Privacy Site',url:'https://thatoneprivacysite.net/',description:'VPN & email privacy comparison'},
    {name:'Breached.to',url:'https://breached.to/',description:'Breach database search'},
    {name:'IntelligenceX',url:'https://intelx.io/?s={email}',description:'Email intelligence search'},
    {name:'DeHashed',url:'https://www.dehashed.com/search?query={email}',description:'Breached credential search'},
    {name:'LeakCheck',url:'https://leakcheck.io/',description:'Breach database lookup'}
  ]},
  {name:'Username OSINT',icon:'\u{1F464}',tools:[
    {name:'Namechk',url:'https://namechk.com/',description:'Username availability checker'},
    {name:'KnowEm',url:'https://knowem.com/',description:'Check 500+ social networks'},
    {name:'UserSearch.org',url:'https://usersearch.org/',description:'Find people by username'},
    {name:'Sherlock',url:'https://github.com/sherlock-project/sherlock',description:'Username enumeration tool'},
    {name:'WhatsMyName',url:'https://github.com/webbreacher/whatsmyname',description:'Username OSINT tool'},
    {name:'Maigret',url:'https://github.com/soxoj/maigret',description:'OSINT username collector'}
  ]},
  {name:'Domain OSINT',icon:'\u{1F310}',tools:[
    {name:'Shodan',url:'https://www.shodan.io/search?query=hostname:{domain}',description:'Internet device search'},
    {name:'Censys',url:'https://search.censys.io/',description:'Internet-wide scanning'},
    {name:'SecurityTrails',url:'https://securitytrails.com/domain/{domain}',description:'DNS & WHOIS history'},
    {name:'VirusTotal',url:'https://www.virustotal.com/gui/domain/{domain}',description:'Domain reputation & scan'},
    {name:'URLScan.io',url:'https://urlscan.io/search/#{domain}',description:'Website scanning & analysis'},
    {name:'BuiltWith',url:'https://builtwith.com/{domain}',description:'Technology profiler'},
    {name:'Wayback Machine',url:'https://web.archive.org/web/*/{domain}',description:'Historical snapshots'}
  ]},
  {name:'IP OSINT',icon:'\u{1F310}',tools:[
    {name:'Shodan IP',url:'https://www.shodan.io/search?query=net:{ip}',description:'IP address scan results'},
    {name:'AbuseIPDB',url:'https://www.abuseipdb.com/check/{ip}',description:'IP abuse reports'},
    {name:'IPVoid',url:'https://www.ipvoid.com/ip-tool/{ip}',description:'IP tools & lookup'},
    {name:'GreyNoise',url:'https://viz.greynoise.io/ip/{ip}',description:'Internet background noise'},
    {name:'ViewDNS.info',url:'https://viewdns.info/ipwhois/?ip={ip}',description:'IP WHOIS lookup'}
  ]},
  {name:'Phone OSINT',icon:'\u{1F4DE}',tools:[
    {name:'NumLookup',url:'https://www.numlookup.com/',description:'Phone number lookup'},
    {name:'TrueCaller',url:'https://www.truecaller.com/',description:'Caller ID & spam check'},
    {name:'CallerID Test',url:'https://calleridtest.com/',description:'Caller ID verification'}
  ]},
  {name:'Social Media OSINT',icon:'\u{1F4F1}',tools:[
    {name:'Social Searcher',url:'https://www.social-searcher.com/',description:'Social media search engine'},
    {name:'Pipl',url:'https://pipl.com/',description:'People search engine'},
    {name:'Full Contact',url:'https://www.fullcontact.com/',description:'Contact enrichment'},
    {name:'Social Links',url:'https://sociallinks.io/',description:'OSINT social media tools'},
    {name:'Twint',url:'https://github.com/twintproject/twint',description:'Twitter OSINT'},
    {name:'Instaloader',url:'https://github.com/instaloader/instaloader',description:'Instagram scraper'}
  ]},
  {name:'Dark Web OSINT',icon:'\u{1F576}\u{FE0F}',tools:[
    {name:'Tor2Web',url:'https://onion.ws/',description:'Tor hidden service viewer'},
    {name:'DarkNet Markets',url:'https://www.deepdotweb.com/',description:'Dark web market news'},
    {name:'Ahmia',url:'https://ahmia.fi/',description:'Tor search engine'}
  ]},
  {name:'Data Breach OSINT',icon:'\u{1F6A8}',tools:[
    {name:'Dehashed',url:'https://www.dehashed.com/',description:'Breach database search'},
    {name:'LeakCheck',url:'https://leakcheck.io/',description:'Breach lookup'},
    {name:'IntelligenceX',url:'https://intelx.io/',description:'Breach intelligence'},
    {name:'BreachDirectory',url:'https://breachdirectory.org/',description:'Breach checker'}
  ]}
];

// ══════════════════════════════════════════════════════════════════════
// MAIN SCAN ENGINE
// ══════════════════════════════════════════════════════════════════════

async function runScan(email){
  const graph=new EvidenceGraph(email);
  const lp=localPart(email);
  const domain=email.split('@')[1];
  const providerInfo=PROV[domain]||null;
  const isDisposable=DISPOSABLE.has(domain);

  graph.addNode('email',email,'init',{initialConfidence:100,evidence:['Target email address'],extra:{provider:providerInfo,disposable:isDisposable}});

  if(isDisposable)graph.addFinding({type:'warning',severity:'high',detail:'Disposable/temporary email provider detected'});
  if(providerInfo)graph.addNode('provider',providerInfo.n,'init',{initialConfidence:100,extra:providerInfo});

  const usernameVars=usernameVariations(lp);

  // Run adapters in parallel
  const adapterResults=await Promise.allSettled(adapters.map(a=>a.check(email,graph).catch(()=>({found:false}))));

  let foundCount=0;
  for(let i=0;i<adapterResults.length;i++){
    const res=adapterResults[i].status==='fulfilled'?adapterResults[i].value:{found:false};
    const adapterName=adapters[i].name;
    if(res.found&&res.data){
      const node=graph.addNode('account',res.data.platform+':'+lp,'adapter',{initialConfidence:res.confidence,evidence:res.evidence,extra:res.data});
      foundCount++;
      if(res.data.username&&res.data.username!==lp){
        graph.addNode('username',res.data.username,res.data.platform,{initialConfidence:70,evidence:['Username found via '+res.data.platform]});
      }
      if(res.data.location)graph.addLocation(res.data.platform,res.data.location);
      if(res.data.avatar)graph.addImage(res.data.platform,res.data.avatar,null);
      if(res.data.created)graph.addTimeline(res.data.platform,'created','Account created',res.data.created);
      if(res.data.lastActive)graph.addTimeline(res.data.platform,'active','Last activity',res.data.lastActive);
    }
  }

  // Infrastructure
  const [dnsRes,certResults,breachResults]=await Promise.allSettled([
    lookupDNS(domain,graph),
    lookupCerts(email,graph),
    checkBreach(email,graph)
  ]);

  const dnsData=dnsRes.status==='fulfilled'?dnsRes.value:null;
  const certs=certResults.status==='fulfilled'?certResults.value:[];
  const breaches=breachResults.status==='fulfilled'?breachResults.value:[];

  if(dnsData){
    graph.addNode('dns',domain,'dns_lookup',{initialConfidence:100,extra:dnsData});

    // Geolocate from A records
    if(dnsData.a?.length){
      for(const ip of dnsData.a.slice(0,2)){
        try{
          const ipData=await geolocateIP(ip);
          if(ipData){
            graph.addNode('ip',ip,'geoip',{initialConfidence:90,extra:ipData});
            const locParts=[ipData.city,ipData.regionName,ipData.country].filter(Boolean);
            if(locParts.length)graph.addLocation('IP ('+ip+')',locParts.join(', '),'infrastructure',{lat:ipData.lat,lon:ipData.lon});
          }
        }catch(e){}
      }
    }

    // Also geolocate from MX records (email server location = where they send/receive email)
    if(dnsData.mx?.length){
      for(const mx of dnsData.mx.slice(0,2)){
        try{
          const mxIps=await resolve4DoH(mx.host.replace(/\.$/,''));
          if(mxIps?.length){
            const ipData=await geolocateIP(mxIps[0]);
            if(ipData){
              graph.addNode('ip',mxIps[0],'mx_geoip',{initialConfidence:85,extra:{...ipData,mxHost:mx.host}});
              const locParts=[ipData.city,ipData.regionName,ipData.country].filter(Boolean);
              if(locParts.length)graph.addLocation('MX ('+mx.host+')',locParts.join(', '),'infrastructure',{lat:ipData.lat,lon:ipData.lon});
            }
          }
        }catch(e){}
      }
    }

    // Also geolocate from NS records (nameserver location)
    if(dnsData.ns?.length){
      try{
        const nsIps=await resolve4DoH(dnsData.ns[0].replace(/\.$/,''));
        if(nsIps?.length){
          const ipData=await geolocateIP(nsIps[0]);
          if(ipData){
            const locParts=[ipData.city,ipData.regionName,ipData.country].filter(Boolean);
            if(locParts.length)graph.addLocation('NS ('+dnsData.ns[0]+')',locParts.join(', '),'infrastructure',{lat:ipData.lat,lon:ipData.lon});
          }
        }
      }catch(e){}
    }
  }

  // Provider-based location hint
  if(providerInfo&&providerInfo.hq){
    graph.addLocation('Provider HQ',providerInfo.hq+', '+providerInfo.c,'provider_hint');
  }

  // Country inference from email patterns
  const countryHints=[];
  if(providerInfo?.c)countryHints.push(providerInfo.c);
  if(dnsData?.a?.length){
    try{
      const ipData=await geolocateIP(dnsData.a[0]);
      if(ipData?.country)countryHints.push(ipData.country);
    }catch(e){}
  }
  if(countryHints.length){
    const counts={};countryHints.forEach(c=>{counts[c]=(counts[c]||0)+1;});
    const sorted=Object.entries(counts).sort((a,b)=>b[1]-a[1]);
    if(sorted[0])graph.addLocation('Inferred',sorted[0][0],'inferred');
  }

  if(certs.length){
    graph.addNode('certificates',domain,'crt.sh',{initialConfidence:95,extra:{certificates:certs}});
    certs.forEach(c=>{graph.addNode('subdomain',c.name,'crt.sh',{initialConfidence:80,extra:c});});
  }

  breaches.forEach(b=>{
    graph.addNode('breach',b.breach,'breach_check',{initialConfidence:90,extra:b});
  });

  // Username pivots (limit to first 3 to avoid rate limits)
  const pivotResults=await Promise.allSettled(usernameVars.slice(0,3).map(v=>pivotUsername(v,graph).catch(()=>null)));

  // Correlation
  const locationCorrelation=correlateLocations(graph);
  const timelineCorrelation=correlateTimeline(graph);
  const identityCluster=generateIdentityCluster(graph);

  return{
    ...graph.toJSON(),
    provider:providerInfo,
    disposable:isDisposable,
    locationCorrelation,
    timelineCorrelation,
    identityCluster,
    osintCategories:OSINT_CATEGORIES,
    pivotCount:[...graph.nodes.values()].filter(n=>n.type==='account').length-foundCount
  };
}

// ══════════════════════════════════════════════════════════════════════
// CACHE
// ══════════════════════════════════════════════════════════════════════

const scanCache=new Map();
const CACHE_TTL=1000*60*30; // 30 minutes

function getCached(email){
  const c=scanCache.get(email);
  if(c&&Date.now()-c.ts<CACHE_TTL)return c.data;
  scanCache.delete(email);
  return null;
}
function setCache(email,data){
  if(scanCache.size>100){const oldest=[...scanCache.entries()].sort((a,b)=>a[1].ts-b[1].ts)[0];scanCache.delete(oldest[0]);}
  scanCache.set(email,{data,ts:Date.now()});
}

// ══════════════════════════════════════════════════════════════════════
// API ROUTES
// ══════════════════════════════════════════════════════════════════════

app.post('/api/scan',async(req,res)=>{
  const{email}=req.body;
  if(!email||!email.includes('@'))return res.status(400).json({error:'Valid email required'});
  const cached=getCached(email);
  if(cached)return res.json({...cached,cached:true});
  try{
    const result=await runScan(email);
    setCache(email,result);
    res.json(result);
  }catch(e){
    console.error('Scan error:',e);
    res.status(500).json({error:'Scan failed: '+e.message});
  }
});

app.get('/api/osint-tools',async(req,res)=>{
  res.json(OSINT_CATEGORIES);
});

app.post('/api/osint-links',async(req,res)=>{
  const{email,category}=req.body;
  if(!email)return res.status(400).json({error:'Email required'});
  const cats=category?OSINT_CATEGORIES.filter(c=>c.name===category):OSINT_CATEGORIES;
  const links=[];
  cats.forEach(cat=>{
    cat.tools.forEach(t=>{
      links.push({category:cat.name,name:t.name,url:t.url.replace(/{email}/g,encodeURIComponent(email)).replace(/{domain}/g,email.split('@')[1]).replace(/{username}/g,localPart(email)).replace(/{ip}/g,''),description:t.description});
    });
  });
  res.json(links);
});

app.get('/api/health',(req,res)=>{
  res.json({status:'ok',uptime:process.uptime(),cache:{size:scanCache.size,maxSize:100},adapters:adapters.length});
});

app.get('/api/stats',(req,res)=>{
  res.json({providers:Object.keys(PROV).length,disposableDomains:DISPOSABLE.size,adapters:adapters.length,osintTools:OSINT_CATEGORIES.reduce((a,c)=>a+c.tools.length,0)});
});

app.listen(PORT,()=>console.log('Email OSINT v2 running on http://localhost:'+PORT));
