import p from '/opt/data/apps/hyperframes/node_modules/puppeteer-core/lib/puppeteer/puppeteer-core.js';
import fs from 'fs';
const W=ms=>new Promise(r=>setTimeout(r,ms));
const b=await p.launch({executablePath:'/opt/data/tools/chromium-1260/chrome-linux64/chrome',headless:true,args:['--no-sandbox','--disable-gpu']});
async function site({w,h,d=2,theme='dark',saved}){const c=await b.createBrowserContext();const pg=await c.newPage();if(saved)await pg.evaluateOnNewDocument(t=>localStorage.setItem('ciphey-theme',t),saved);await pg.setViewport({width:w,height:h,deviceScaleFactor:d});await pg.emulateMediaFeatures([{name:'prefers-color-scheme',value:theme}]);await pg.goto('https://bee-san.github.io/Ciphey/',{waitUntil:'networkidle0'});return pg}
async function run(pg,t){await pg.focus('#input');await pg.evaluate(t=>document.execCommand('insertText',false,t),t);await W(200);await pg.click('#identify');await pg.waitForFunction(()=>document.querySelector('#progress').hidden&&document.querySelector('.answer__text'),{timeout:30000});await W(900)}
const rect=(pg,q)=>pg.evaluate(q=>[...document.querySelectorAll(q)].map(e=>{const r=e.getBoundingClientRect();return[r.x,r.y,r.width,r.height,e.innerText?.slice(0,60)]}),q);
const log={};
const done=pg=>pg.waitForFunction(()=>document.querySelector('#progress').hidden&&document.querySelector('.answer__text'),{timeout:30000});
const ex=async(pg,id)=>{await pg.evaluate(id=>document.querySelector(`#examples [data-example="${id}"]`).click(),id);await done(pg);await W(900)};
// layers: the site's own boxes
let pg=await site({w:1800,h:900,d:4});await ex(pg,'chain');await pg.click('#path-only');await W(600);
const full=await pg.evaluate(()=>[...document.querySelectorAll('#graph .box')].map(b=>b.innerText));log.boxes=full;
let i=0;for(const b of await pg.$$('#graph .box')){await b.screenshot({path:`cap/box${i++}.png`,omitBackground:true})}
log.boxcss=await pg.evaluate(()=>{const c=getComputedStyle(document.querySelector('#graph .box'));return [c.borderRadius,c.backgroundColor,getComputedStyle(document.querySelector('#graph')).backgroundColor]});
await pg.close();
const E2=fs.readFileSync('cap/emoji.txt','utf8');
for(const [n,w,h] of [['hero',620,700]]){pg=await site({w,h,d:3});await pg.focus('#input');await pg.evaluate(t=>document.execCommand('insertText',false,t),E2);await W(300);await pg.evaluate(()=>document.activeElement.blur());await pg.screenshot({path:`cap/${n}-in.png`,fullPage:true});log[n+'in']=await rect(pg,'#input,.tool,#identify,h1,form');await pg.click('#identify');await done(pg);await W(900);await pg.screenshot({path:`cap/${n}-out.png`,fullPage:true});log[n+'out']=await rect(pg,'.answer__card,.graph-head,#graph');await(await pg.$('.answer__card')).screenshot({path:`cap/${n}-card.png`});await pg.close()}
const ids={flag:'flag{this_is_fine}',btc:'1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',yt:'https://www.youtube.com/watch?v=dQw4w9WgXcQ',ip:'192.168.0.1',jwt:null};
for(const [k,t] of Object.entries(ids)){pg=await site({w:432,h:900,d:4});if(t)await run(pg,t);else await ex(pg,k);await(await pg.$('.answer__card')).screenshot({path:`cap/n-${k}.png`});log['n'+k]=await rect(pg,'.answer__card');await pg.close()}
pg=await site({w:1240,h:720,d:2});await ex(pg,'ctf-flag');await pg.screenshot({path:'cap/desk-ctf.png'});await pg.close();
pg=await site({w:900,h:640,d:2});await pg.screenshot({path:'cap/card-home.png'});log.home=await rect(pg,'h1,#input,#identify');await pg.close();
console.log(JSON.stringify(log,null,0));await b.close();
