'use strict';
const checks=[
 ['openluat','wss://lbsmqtt.airm2m.com:8084/mqtt'],
 ['emqx','wss://broker.emqx.io:8084/mqtt'],
 ['hivemq','wss://broker.hivemq.com:8884/mqtt'],
 ['mosquitto','wss://test.mosquitto.org:8081']
];
function runProbe(id,url){
 const result=document.getElementById(id);result.textContent='检测中…';
 return new Promise(resolve=>{
  let socket=null,finished=false;const started=performance.now();
  const finish=text=>{if(finished)return;finished=true;clearTimeout(timer);result.textContent=text;try{socket?.close()}catch(_){}resolve()};
  const timer=setTimeout(()=>finish('连接超时'),10000);
  try{
   socket=new WebSocket(url,['mqtt']);socket.binaryType='arraybuffer';
   socket.onopen=()=>{
    const name='frdiag_'+Math.random().toString(16).slice(2,10);
    const cid=new TextEncoder().encode(name), header=[0,4,77,81,84,84,4,2,0,25];
    socket.send(new Uint8Array([0x10,header.length+2+cid.length,...header,0,cid.length,...cid]));
   };
   socket.onmessage=async event=>{
    try{const data=event.data instanceof Blob?await event.data.arrayBuffer():event.data;const b=new Uint8Array(data);if(b.length>=4&&b[0]===0x20&&b[1]===2)finish(b[3]===0?'连接成功 · '+Math.round(performance.now()-started)+'ms':'连接失败');}catch(_){finish('连接失败')}
   };
   socket.onerror=()=>finish('连接失败');socket.onclose=()=>finish('连接失败');
  }catch(_){finish('连接失败')}
 });
}
document.getElementById('run').addEventListener('click',async()=>{const b=document.getElementById('run');b.disabled=true;try{await Promise.all(checks.map(([id,url])=>runProbe(id,url)))}finally{b.disabled=false;b.textContent='重新检测'}});
