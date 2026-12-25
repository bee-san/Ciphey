// Draws the README's pictures from the captures in cap/ (capture1.mjs to capture3.mjs). Usage: node pictures.mjs [name ...]
import p from '/opt/data/apps/hyperframes/node_modules/puppeteer-core/lib/puppeteer/puppeteer-core.js';
import fs from 'fs';
const only=process.argv.slice(2);
const css=`@font-face{font-family:N;src:url(fonts/AtkinsonNext.woff2);font-weight:200 800}@font-face{font-family:M;src:url(fonts/AtkinsonMono.woff2);font-weight:200 800}
*{box-sizing:border-box;margin:0}body{font-family:N;color:#0c1330;background:transparent}.p{position:relative;overflow:hidden;border-radius:20px;background:#c9d6f8}
.a{position:absolute}h1{font-weight:800;letter-spacing:-.025em;line-height:1.02}img{display:block}.w{border-radius:16px;overflow:hidden;background:#0c1330}
.b{display:inline-block;font-weight:800;border-radius:12px;padding:11px 20px 12px;font-size:23px;white-space:nowrap}.m{font-family:M;font-weight:700}`;
// a crop of a capture: css box x,y,w,h of a page captured at density d, shown s times its size
const crop=(f,W,x,y,w,h,s,r=14)=>`<div style="width:${w*s}px;height:${h*s}px;overflow:hidden;position:relative;border-radius:${r}px"><img src="cap/${f}" style="position:absolute;width:${W*s}px;left:${-x*s}px;top:${-y*s}px"></div>`;
const at=(x,y,html,more='')=>`<div class="a" style="left:${x}px;top:${y}px;${more}">${html}</div>`;
const T={};
T.hero=[830,467,`<div class="p" style="width:830px;height:467px">${at(40,34,'<h1 style="font-size:66px">What does this say?</h1>')}
${at(40,124,crop('hero-in.png',620,16.7,280.5,586,163.5,1,16))}${at(256,262,`<img src="cap/hero-card.png" style="width:534px">`)}</div>`];
const {y:PY,h:PH}=JSON.parse(fs.readFileSync('cap/phone.json'));const HC=96+PH-14;
T['hero-phone']=[480,Math.round(HC+225+26),`<div class="p" style="width:480px;height:${Math.round(HC+225+26)}px">${at(24,28,'<h1 style="font-size:47px">What does this say?</h1>')}
${at(24,96,crop('hero-in-phone.png',464,16.7,PY,430.6,PH,1,16))}${at(24,HC,`<div style="width:432px"><img src="cap/hero-card-phone.png" style="width:432px"></div>`)}</div>`];
T.browser=[400,340,`<div class="p" style="width:400px;height:340px;background:#ffc933">${at(26,24,'<h1 style="font-size:36px">Use it in<br>your browser</h1>')}
${at(26,118,'<div class="b" style="background:#0c1330;color:#fff">Open the website</div>')}${at(26,190,crop('card-home.png',900,271.8,232,608.4,231,.572,14))}</div>`];
T.discord=[400,340,`<div class="p" style="width:400px;height:340px;background:#5865f2;color:#fff">${at(26,24,'<h1 style="font-size:36px">Use the<br>Discord bot</h1>')}
${at(26,118,'<div class="b" style="background:#fff;color:#0c1330">Join the server</div>')}${at(26,216,'<div style="font-size:23px;font-weight:600">In #bots, type</div><div class="m" style="font-size:36px;letter-spacing:-.04em;margin-top:6px">$ciphey aGVsbG8=</div>')}</div>`];
const step=(i,x,y,s,r=0)=>at(x,y,`<img src="cap/box${i}.png" style="width:${198*s}px">`,`filter:none;transform:rotate(${r}deg)`);
T.layers=[830,640,`<div class="p" style="width:830px;height:640px;background:#2f8fcb">${[0,1,2,3,4].map(i=>step(i,34+i*100,30+i*82,1.6)).join('')}${at(256,440,'<img src="cap/hero-card.png" style="width:540px">')}</div>`];
T['layers-phone']=[480,742,`<div class="p" style="width:480px;height:742px;background:#2f8fcb">${[0,1,2,3,4].map(i=>step(i,24+i*22,24+i*94,1.7)).join('')}${at(24,494,'<img src="cap/hero-card-phone.png" style="width:432px">')}</div>`];
const ids=[['yt',34,30,-2],['flag',424,48,1.5],['btc',30,262,1.5],['jwt',420,300,-2]];
T.identify=[830,560,`<div class="p" style="width:830px;height:560px">${ids.map(([k,x,y,r])=>at(x,y,`<img src="cap/n-${k}.png" style="width:374px">`,`transform:rotate(${r}deg)`)).join('')}</div>`];
T['identify-phone']=[480,800,`<div class="p" style="width:480px;height:800px">${[['yt',26,26,-1.5],['flag',54,240,1.5],['jwt',26,502,-1.5]].map(([k,x,y,r])=>at(x,y,`<img src="cap/n-${k}.png" style="width:400px">`,`transform:rotate(${r}deg)`)).join('')}</div>`];
T.paste=[830,520,`<div class="p" style="width:830px;height:520px;background:#2f8fcb">${at(40,40,crop('desk-paste.png',940,0,0,940,551,.798,16))}</div>`];
// one page, each strip of it captured in another theme
const th=['barbie','evangelion','lumon','tron-legacy','miku'];const W=830,H=560,sl=90;
T.themes=[W,H,`<div class="p" style="width:${W}px;height:${H}px;background:#0c1330">${th.map((t,i)=>{const n=th.length,w=(W+sl)/n,a=i*w,e=a+w-(i<n-1?5:0);return `<img class="a" src="cap/theme-${t}.png" style="left:0;top:0;width:${W}px;clip-path:polygon(${a}px 0,${e}px 0,${e-sl}px ${H}px,${a-sl}px ${H}px)">`}).join('')}</div>`];
const b=await p.launch({executablePath:'/opt/data/tools/chromium-1260/chrome-linux64/chrome',headless:true,args:['--no-sandbox','--disable-gpu','--allow-file-access-from-files']});
for(const [n,[w,h,html]] of Object.entries(T)){if(only.length&&!only.includes(n))continue;const pg=await b.newPage();await pg.setViewport({width:w,height:h,deviceScaleFactor:2});const f=`_${n}.html`;fs.writeFileSync(f,`<!doctype html><meta charset=utf-8><style>${css}</style>${html}`);
 await pg.goto('file://'+process.cwd()+'/'+f,{waitUntil:'networkidle0'});await pg.evaluate(()=>document.fonts.ready);await pg.screenshot({path:`out/${n}.png`,omitBackground:true});fs.unlinkSync(f);await pg.close()}
await b.close();
