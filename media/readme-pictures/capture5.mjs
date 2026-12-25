import p from '/opt/data/apps/hyperframes/node_modules/puppeteer-core/lib/puppeteer/puppeteer-core.js';
import fs from 'fs';
const W=ms=>new Promise(r=>setTimeout(r,ms));
const b=await p.launch({executablePath:'/opt/data/tools/chromium-1260/chrome-linux64/chrome',headless:true,args:['--no-sandbox','--disable-gpu']});
async function site({w,h,d=2,theme='dark',saved}){const c=await b.createBrowserContext();const pg=await c.newPage();if(saved)await pg.evaluateOnNewDocument(t=>localStorage.setItem('ciphey-theme',t),saved);await pg.setViewport({width:w,height:h,deviceScaleFactor:d});await pg.emulateMediaFeatures([{name:'prefers-color-scheme',value:theme}]);await pg.goto('https://bee-san.github.io/Ciphey/',{waitUntil:'networkidle0'});return pg}
async function run(pg,t){await pg.focus('#input');await pg.evaluate(t=>document.execCommand('insertText',false,t),t);await W(200);await pg.click('#identify');await pg.waitForFunction(()=>document.querySelector('#progress').hidden&&document.querySelector('.answer__text'),{timeout:30000});await W(900)}
const rect=(pg,q)=>pg.evaluate(q=>[...document.querySelectorAll(q)].map(e=>{const r=e.getBoundingClientRect();return[r.x,r.y,r.width,r.height,e.innerText?.slice(0,60)]}),q);
const log={};
let pg=await site({w:432,h:900,d:4});await pg.evaluate(()=>document.querySelector('#examples [data-example="md5"]').click());await pg.waitForFunction(()=>document.querySelector('#progress').hidden&&document.querySelector('.answer__text'),{timeout:30000});await W(900);await(await pg.$('.answer__card')).screenshot({path:'cap/n-md5.png'});console.log(await pg.evaluate(()=>document.querySelector('#answer').innerText));
await pg.close();
// where to crop each card: its corner radius, and the bottom of the value
for(const [k,t] of Object.entries({flag:'flag{this_is_fine}',yt:'https://www.youtube.com/watch?v=dQw4w9WgXcQ',btc:'1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',ip:'192.168.0.1',md5:'5f4dcc3b5aa765d61d8327deb882cf99'})){pg=await site({w:432,h:900,d:4});await run(pg,t);log[k]=await pg.evaluate(()=>{const c=document.querySelector('.answer__card').getBoundingClientRect(),v=document.querySelector('.answer__text').getBoundingClientRect(),s=getComputedStyle(document.querySelector('.answer__card'));return{w:c.width,h:c.height,value:v.bottom-c.top,r:s.borderRadius,bg:s.backgroundColor}});await pg.close()}
console.log(JSON.stringify(log));
const c=await b.createBrowserContext();pg=await c.newPage();await pg.setViewport({width:760,height:900,deviceScaleFactor:2});await pg.emulateMediaFeatures([{name:'prefers-color-scheme',value:'dark'}]);await pg.goto('https://bee-san.github.io/Ciphey/chat/',{waitUntil:'networkidle0'});await pg.screenshot({path:'cap/chat.png'});console.log(await pg.evaluate(()=>document.body.innerText.slice(0,2500)));
await b.close();
