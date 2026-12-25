// Draws the README's pictures from the captures in cap/ (capture*.mjs). Usage: node pictures.mjs [name ...]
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
T['identify-phone']=[480,760,`<div class="p" style="width:480px;height:760px">${[['yt',26,28,-1.5],['btc',54,250,1.5],['flag',26,482,-1.5]].map(([k,x,y,r])=>at(x,y,`<img src="cap/n-${k}.png" style="width:400px">`,`transform:rotate(${r}deg)`)).join('')}</div>`];
T.paste=[830,520,`<div class="p" style="width:830px;height:520px;background:#2f8fcb">${at(40,40,crop('desk-paste.png',940,0,0,940,551,.798,16))}</div>`];
// one page in six of the site's themes
const th=['barbie','evangelion','miku','nerv','lumon','girly'];
const mini=(t,x,y,w)=>at(x,y,`<img src="cap/mini-${t}.png" style="width:${w}px;border-radius:14px">`);
T.themes=[830,900,`<div class="p" style="width:830px;height:900px;background:#0c1330">${th.map((t,i)=>mini(t,24+(i%2)*398,24+Math.floor(i/2)*289,384)).join('')}</div>`];

// ---- version 2 pictures ----
const sh='box-shadow:0 18px 34px rgba(3,7,24,.55)';
// a capture of an answer card, cut below the value: w css px of the 400 px card, shown s times its size
const V={flag:[84,238.8],yt:[117.2,192.2],btc:[117.2,192.2],md5:[84,159]};
const card=(k,x,y,s,r)=>{const[v,h]=V[k];return `<div class="a" style="left:${x}px;top:${y}px;width:${400*s}px;height:${(v+17)*s}px;border-radius:${18*s}px;overflow:hidden;background:#ffc933;transform:rotate(${r}deg);${sh}"><div style="height:${(v+4)*s}px;overflow:hidden"><img src="cap/n-${k}.png" style="width:${400*s}px"></div></div>`};
const RAW=['5f4dcc3b5aa765d61d8327deb882cf99','NjY2YzYxNjc3YjYzMzE3MDY4MzM3OTVm','1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa','-.-. .. .--. .... . -.--','VVRKc2QyRkhWalZKU0VKc1dsZDRla2xI','flag{this_is_fine}','6CPZDHHQT6IYL4E7SGT7BH4RUPYJ7ENB','https://www.youtube.com/watch?v=dQw4w9WgXcQ'];
const rain=(w,h,col,fs=44,rot=-8)=>`<div class="a m" style="left:-120px;top:-90px;width:${w+500}px;transform:rotate(${rot}deg);font-size:${fs}px;line-height:1.28;color:${col};white-space:nowrap">${Array.from({length:Math.ceil((h+300)/(fs*1.28))},(_,i)=>`<div style="margin-left:${-((i*137)%260)}px">${RAW[i%RAW.length]} ${RAW[(i+3)%RAW.length]} ${RAW[(i+5)%RAW.length]}</div>`).join('')}</div>`;
const ID={A:['#0c1330','#1f2b5c','flag'],B:['#2f8fcb','#2a7fb5','yt'],C:['#0c1330','#1f2b5c','yt']};
for(const[k,[bg,fg,hero]]of Object.entries(ID)){
 const o=hero==='flag'?['yt','flag']:['flag','yt'];
 T['identify-'+k]=[830,520,`<div class="p" style="width:830px;height:520px;background:${bg}">${rain(830,520,fg)}${card(o[0],-34,26,.92,-7)}${card('md5',500,36,.86,6)}${card('btc',430,402,.9,4)}${hero==='flag'?card('flag',74,176,1.62,-3):card('yt',84,150,1.56,-3)}</div>`];
 T['identify-'+k+'-phone']=[480,560,`<div class="p" style="width:480px;height:560px;background:${bg}">${rain(480,560,fg,38)}${card(o[0],-40,26,.86,-7)}${card('md5',170,132,.8,6)}${card('btc',116,428,.92,5)}${hero==='flag'?card('flag',18,256,1.1,-3):card('yt',18,236,1.1,-3)}</div>`];}
// 0.12 against 0.13: every square is one of the benchmark's 376 texts
const grid=(n,cols,sz,g,on,off)=>`<div style="display:grid;grid-template-columns:repeat(${cols},${sz}px);gap:${g}px">${Array.from({length:376},(_,i)=>`<i style="height:${sz}px;border-radius:2px;background:${i<n?on:off}"></i>`).join('')}</div>`;
const side=(v,d,n,big,on,col,cols,sz,g)=>`<div style="color:${col}"><div style="font-size:24px;font-weight:600">Ciphey ${v}</div><div style="font-weight:800;font-size:${big}px;letter-spacing:-.045em;line-height:.95;margin:2px 0 2px -3px">${d}</div><div style="font-size:27px;font-weight:800;margin-bottom:22px">decoders</div>${grid(n,cols,sz,g,on,'#1d2752')}<div style="font-size:23px;font-weight:800;margin-top:14px;letter-spacing:-.01em">${n} of 376 texts decoded right</div></div>`;
const low=(x,y,h)=>`<div class="a" style="left:${x}px;bottom:${y}px">${h}</div>`;
T.glowup=[830,620,`<div class="p" style="width:830px;height:620px;background:#0c1330">${low(36,34,side('0.12',24,79,86,'#7f8fc8','#b3bcdf',26,10,3.3))}${low(436,34,side('0.13',133,311,236,'#ffc933','#eef1fc',26,10,3.3))}</div>`];
T['glowup-phone']=[480,960,`<div class="p" style="width:480px;height:960px;background:#0c1330">${at(28,26,side('0.12',24,79,72,'#7f8fc8','#b3bcdf',32,10,3.2))}${low(28,30,side('0.13',133,311,196,'#ffc933','#eef1fc',32,10,3.2))}</div>`];
// the wall: every name that list_decoders gives, written as the website writes them (web/src/lib/names.ts)
const fix={a1z26:'A1Z26',atbash:'Atbash',caesar:'Caesar',railfence:'Rail fence',rot18:'ROT18',rot47:'ROT47',simplesubstitution:'Simple substitution',Vigenere:'Vigenère','Vigenere Autokey':'Vigenère autokey'};
const all=JSON.parse(fs.readFileSync('cap/decoders.json')).map(d=>d.name);
const gloss={Base100:'emoji','Kenny code':'from South Park','Standard Galactic Alphabet':'from Minecraft','Core Socialist Values':'yes, really',Whitespace:'just spaces',Runic:'actual runes'};
const loud=[['Malbolge','Pig Latin'],['Standard Galactic Alphabet'],['Kenny code','Base100','Runic'],['Core Socialist Values'],['Whitespace','Brainfuck'],['Upside-down Text','Ook!'],['Chuck Norris unary'],['Periodic table','DNA Codon']];
const L=loud.flat();for(const n of L)if(!all.includes(n))throw Error(n);
const quiet=all.filter(n=>!L.includes(n));
function wall(w,loudRows,small){const max=w-56,rows=[];let row=[],len=0;const width=t=>[...t].reduce((a,c)=>a+(/[iljt!, .\-']/.test(c)?.3:/[mwMW]/.test(c)?.86:/[A-Z0-9]/.test(c)?.63:.54),0)*small;
 for(const n of quiet){const x=width(fix[n]??n)+(row.length?small*.75:0);if(len+x>max){rows.push(row);row=[];len=0}row.push(n);len+=x}rows.push(row);
 const out=[],each=rows.length/loudRows.length;let k=0;loudRows.forEach((l,i)=>{out.push(['L',l]);while(k<Math.round(each*(i+1)))out.push(['S',rows[k++]])});
 return `<div id="wall" class="p" style="width:${w}px;background:#2f8fcb;padding:20px 28px 24px">${out.map(([t,r])=>`<div class="r" data-t="${t}" style="display:flex;justify-content:space-between;align-items:baseline;white-space:nowrap;font-weight:800;letter-spacing:-.02em;${t==='L'?`color:#fff;font-size:30px;line-height:1.02;letter-spacing:-.035em;margin:9px 0 5px`:`color:#0c1330;font-size:${small}px;line-height:1.4`}">${r.map(x=>`<span>${fix[x]??x}${t==='L'&&gloss[x]?`<small style="font-size:.36em;letter-spacing:0;color:#0c1330;margin-left:.35em">${gloss[x]}</small>`:''}</span>`).join('')}</div>`).join('')}</div>`}
const two=[['Malbolge','Pig Latin','Runic'],['Standard Galactic Alphabet'],['Kenny code','Base100'],['Whitespace','Brainfuck','Ook!'],['Upside-down Text','DNA Codon'],['Core Socialist Values'],['Chuck Norris unary','Periodic table']];
T.wall=[830,0,wall(830,two,18)];T['wall-phone']=[480,0,wall(480,two,20)];
// by hand: the website's own panel
const lay=(x,y,h)=>`<div class="a" style="left:${x}px;top:${y}px;border-radius:16px;${sh}">${h}</div>`;
const HG=(s)=>crop('hand-graph.png',760,G[0],G[1],G[2],G[3],s,16),HL=(s)=>crop('hand-list.png',760,K[0],K[1],K[2],K[3],s,16);
const G=[17,437,726,232],K=[17,1789,727,350];
T.hand=[830,535,`<div class="p" style="width:830px;height:535px;background:#0c1330">${rain(830,535,'#1f2b5c')}${lay(24,30,HG(1.02))}${lay(150,190,HL(.9))}</div>`];
const b=await p.launch({executablePath:'/opt/data/tools/chromium-1260/chrome-linux64/chrome',headless:true,args:['--no-sandbox','--disable-gpu','--allow-file-access-from-files']});
for(const [n,[w,h,html]] of Object.entries(T)){if(only.length&&!only.includes(n))continue;const pg=await b.newPage();await pg.setViewport({width:w,height:h||900,deviceScaleFactor:2});const f=`_${n}.html`;fs.writeFileSync(f,`<!doctype html><meta charset=utf-8><style>${css}</style>${html}`);
 await pg.goto('file://'+process.cwd()+'/'+f,{waitUntil:'networkidle0'});await pg.evaluate(()=>document.fonts.ready);
 if(n.startsWith('wall')){const c=await pg.evaluate(()=>{let min=99,names=0;for(const r of document.querySelectorAll('.r')){const W=r.clientWidth,kids=[...r.children],loud=r.dataset.t==='L';names+=kids.length;let f=parseFloat(getComputedStyle(r).fontSize);const need=()=>kids.reduce((a,k)=>a+k.getBoundingClientRect().width,0)+f*(loud?.35:.5)*(kids.length-1);const set=v=>{f=v;r.style.fontSize=f+'px'};while(need()>W)set(f-.25);if(loud)while(need()<W-2&&f<(W<500?46:70))set(f+.25);if(need()>W)set(f-.25);if(!loud&&need()<W*.78)r.style.justifyContent='flex-start',r.style.gap='14px';min=Math.min(min,f)}return{names,min,h:document.querySelector('#wall').offsetHeight}});console.log(n,c);await pg.setViewport({width:w,height:c.h,deviceScaleFactor:2})}
 await pg.screenshot({path:`out/${n}.png`,omitBackground:true});fs.unlinkSync(f);await pg.close()}
await b.close();
