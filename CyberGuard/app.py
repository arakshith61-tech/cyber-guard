from datetime import datetime
from html import escape
import json
import time

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from ai_engine import AIAnomalyEngine
from database import get_recent_events, initialize_database
from feature_engine import extract_features
from risk_engine import analyze_system
from safe_simulator import simulate_file_activity


st.set_page_config(page_title="CyberGuard | Command Center", page_icon="🛡️", layout="wide")
initialize_database()

MODULES = [
    "File Protection", "Process Monitor", "Network Monitor",
    "Behavior Monitor", "AI Analysis", "Privacy Monitor",
]
EVENT_MODULE = {
    "CREATED": "File Protection", "MODIFIED": "File Protection",
    "DELETED": "File Protection", "RENAMED": "File Protection",
    "SECURITY_ALERT": "File Protection", "CAMERA_ACCESS": "Privacy Monitor",
}
NORMAL_DATA = [
    [3, 1, 0, 0, 2, 0, 0, 1.0], [4, 1, 0, 0, 3, 0, 0, 0.8],
    [5, 2, 0, 0, 3, 0, 0, 1.2], [4, 1, 0, 1, 2, 0, 0, 0.7],
    [6, 2, 0, 0, 4, 0, 0, 1.1], [5, 1, 0, 0, 4, 0, 0, 0.9],
    [7, 2, 0, 0, 5, 0, 0, 1.3], [4, 1, 0, 0, 3, 0, 0, 0.8],
    [6, 2, 1, 0, 3, 0, 0, 1.0], [5, 2, 0, 0, 3, 0, 0, 0.9],
]


def analyze(events):
    engine = AIAnomalyEngine()
    engine.train(NORMAL_DATA)
    features = extract_features(events)
    ai_result = engine.analyze(features)
    risk_result = analyze_system()
    return features, ai_result, risk_result


def risk_color(status):
    return {
        "NORMAL": "green", "LOW": "green", "ELEVATED": "amber",
        "HIGH": "red", "CRITICAL": "red",
    }.get(status, "muted")


def event_rows(events):
    result = []
    for event in events:
        event_type = str(event[2])
        path = str(event[3] or "")
        filename = path.replace("\\", "/").split("/")[-1] if path else "—"
        result.append({
            "Time": str(event[1]), "Event": event_type,
            "Module": EVENT_MODULE.get(event_type, "System"),
            "Severity": str(event[4] or "INFO"),
            "Details": str(event[5] or ""), "File": filename,
            "Full path": path,
        })
    return result


def module_state(name, events, ai_result):
    if name == "File Protection":
        alerts = [e for e in events if e[2] == "SECURITY_ALERT"]
        return ("HIGH RISK", "red") if alerts else ("EVENT HISTORY", "cyan")
    if name == "AI Analysis":
        return ("UNUSUAL PATTERN", "amber") if ai_result["prediction"] == -1 else ("ANALYZED", "violet")
    if name == "Behavior Monitor":
        return "NO KEY INPUT CAPTURE", "green"
    if name == "Privacy Monitor":
        return "PERMISSION CHECK ONLY", "muted"
    return "NOT CONFIGURED", "muted"


def globe_markup(events, ai_result):
    """Return a self-contained WebGL globe; all geometry stays local to the browser."""
    alert = any(e[2] == "SECURITY_ALERT" for e in events)
    module_points = [
        ("File Protection", "FP", 42, -102), ("Process Monitor", "PM", 52, 8),
        ("Network Monitor", "NM", 24, 115), ("Behavior Monitor", "BM", -23, 135),
        ("AI Analysis", "AI", -18, 22), ("Privacy Monitor", "PR", -24, -140),
    ]
    module_info = {
        "File Protection": f"{sum(e[2] in ('CREATED', 'MODIFIED', 'DELETED', 'RENAMED', 'SECURITY_ALERT') for e in events)} recorded file events · safe demo available",
        "Process Monitor": "No process telemetry collected · backend not configured",
        "Network Monitor": "No network telemetry collected · backend not configured",
        "Behavior Monitor": "No keyboard capture · aggregate file-event features only",
        "AI Analysis": f"Local Isolation Forest · anomaly score {ai_result['anomaly_score']:.4f}",
        "Privacy Monitor": "Permission check only · no current camera-use telemetry",
    }
    modules = []
    for name, short, lat, lon in module_points:
        state, color = module_state(name, events, ai_result)
        tone = {"red": "#ff667e", "amber": "#ffc36a", "green": "#49e7aa", "cyan": "#57e4ff", "violet": "#bd9cff", "muted": "#a9bfd0"}.get(color, "#a9bfd0")
        modules.append({"name": name, "short": short, "lat": lat, "lon": lon, "color": tone, "state": state, "info": module_info[name]})
    module_cards = "".join(
        f'<a class="module-card" style="--tone:{escape(m["color"])}" '
        f'data-module-short="{escape(m["short"])}" '
        f'href="?module={escape(m["name"].replace(" ", "%20"))}" target="_blank" rel="noopener" '
        f'aria-label="Open {escape(m["name"])}; status {escape(m["state"])}">'
        f'<span class="module-title"><i class="module-dot"></i>{escape(m["name"])}</span>'
        f'<span class="module-state">{escape(m["state"])}</span>'
        f'<span class="module-preview">{escape(m["info"])}</span></a>'
        for m in modules
    )
    connector_marks = "".join(
        f'<path class="connector-line" id="connector-line-{escape(m["short"])}"/>'
        f'<circle class="connector-end" id="connector-end-{escape(m["short"])}" r="2.5"/>'
        for m in modules
    )
    config = json.dumps({"modules": modules}, separators=(",", ":"))
    return r'''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>
*{box-sizing:border-box}html,body{margin:0;background:transparent;color:#dff7ff;font-family:Segoe UI,Arial,sans-serif;overflow:hidden;cursor:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='28' height='34' viewBox='0 0 28 34'%3E%3Cpath d='M3 2v25l7-6 5 10 4-2-5-10h9z' fill='%23050b12' stroke='%236ce7ff' stroke-width='2' stroke-linejoin='round'/%3E%3C/svg%3E") 3 2,auto}.stage{height:510px;position:relative;overflow:hidden;border:1px solid rgba(82,177,235,.20);border-radius:12px;background:radial-gradient(ellipse at 50% 48%,rgba(10,46,76,.38),rgba(3,11,20,.84) 70%);cursor:inherit}.stage:after{content:"";position:absolute;inset:0;pointer-events:none;z-index:4;background:repeating-linear-gradient(0deg,transparent 0 5px,rgba(102,193,255,.025) 6px,transparent 7px);opacity:.65}.scene{position:absolute;inset:34px 0 30px;display:grid;place-items:center;z-index:1}.earth{width:min(100%,470px);height:min(100%,470px);display:block}.hud{position:absolute;z-index:5;top:14px;left:16px;color:#8cb2ce;font-size:10px;letter-spacing:.16em}.live{position:absolute;z-index:5;right:16px;top:14px;color:#69e5b1;font-size:10px;letter-spacing:.12em}.live:before{content:"";display:inline-block;width:6px;height:6px;background:#54f1ae;border-radius:50%;margin-right:7px;box-shadow:0 0 8px #54f1ae}.foot{position:absolute;z-index:5;bottom:12px;left:16px;color:#7e9bb2;font-size:9px;letter-spacing:.1em}.labels{display:none}.connectors{position:absolute;inset:0;width:100%;height:100%;z-index:2;overflow:visible;pointer-events:none}.connector-line{fill:none;stroke:rgba(92,207,246,.42);stroke-width:1;vector-effect:non-scaling-stroke}.connector-end{fill:#7feaff;fill-opacity:.82;stroke:#4ccfff;stroke-opacity:.5;stroke-width:.8;vector-effect:non-scaling-stroke;filter:drop-shadow(0 0 3px rgba(54,193,255,.62))}.module-layer{position:absolute;inset:52px 12px 42px;z-index:3;display:grid;grid-template-columns:minmax(150px,1fr) minmax(250px,470px) minmax(150px,1fr);grid-template-rows:repeat(3,minmax(60px,1fr));align-items:center;pointer-events:none}.module-card{position:relative;display:block;width:100%;max-width:196px;min-height:48px;padding:8px 10px;text-decoration:none;color:#dff7ff;background:linear-gradient(145deg,rgba(5,22,37,.95),rgba(5,16,28,.92));border:1px solid color-mix(in srgb,var(--tone) 60%,transparent);border-radius:8px;box-shadow:0 0 16px color-mix(in srgb,var(--tone) 12%,transparent);pointer-events:auto;transition:background .18s,border-color .18s,box-shadow .18s,transform .18s;cursor:inherit}.module-card:hover,.module-card:focus-visible{z-index:2;background:rgba(7,32,50,.99);border-color:var(--tone);box-shadow:0 0 20px color-mix(in srgb,var(--tone) 35%,transparent);transform:none;outline:none}.module-card:focus-visible{outline:2px solid #e2fbff;outline-offset:3px}.module-title{display:flex;align-items:center;gap:7px;font-weight:600;font-size:11px;line-height:1.25}.module-dot{width:7px;height:7px;flex:none;border-radius:50%;background:var(--tone);box-shadow:0 0 8px var(--tone)}.module-state{display:block;margin:4px 0 0 14px;color:var(--tone);font-size:8px;letter-spacing:.08em;line-height:1.2}.module-preview{position:absolute;left:0;top:calc(100% + 5px);display:block;visibility:hidden;opacity:0;min-width:190px;max-width:235px;padding:8px 10px;border:1px solid color-mix(in srgb,var(--tone) 65%,transparent);border-radius:7px;background:rgba(3,14,25,.98);color:#9fbad0;font-size:9px;line-height:1.45;box-shadow:0 8px 20px rgba(0,0,0,.45);transition:opacity .15s,visibility .15s;pointer-events:none}.module-card:hover .module-preview,.module-card:focus-visible .module-preview{visibility:visible;opacity:1}.module-card:nth-child(1){grid-column:1;grid-row:1;justify-self:start}.module-card:nth-child(2){grid-column:1;grid-row:2;justify-self:start}.module-card:nth-child(3){grid-column:1;grid-row:3;justify-self:start}.module-card:nth-child(4){grid-column:3;grid-row:1;justify-self:end}.module-card:nth-child(5){grid-column:3;grid-row:2;justify-self:end}.module-card:nth-child(6){grid-column:3;grid-row:3;justify-self:end}.stage.error .foot{color:#ffbf73}
@media(max-width:700px){.stage{height:510px}.hud,.live{font-size:8px}.module-layer{inset:48px 7px 40px;grid-template-columns:minmax(112px,1fr) minmax(90px,.7fr) minmax(112px,1fr)}.module-card{max-width:142px;min-height:48px;padding:7px 6px}.module-title{font-size:9px;gap:5px}.module-state{font-size:7px;margin-left:12px}.module-preview{min-width:150px;max-width:175px;font-size:8px}.earth{width:min(100%,320px);height:min(100%,320px)}}
@media(prefers-reduced-motion:reduce){.stage:after{display:none}}
</style></head><body><div class="stage" id="stage"><div class="hud">CYBERGUARD INTERNAL MODULE TOPOLOGY</div><div class="live">LOCAL TELEMETRY VIEW</div><div class="scene"><canvas class="earth" id="earth" role="img" aria-label="Rotating holographic Earth with recognizable continents, 1400 distributed surface points, and six interactive CyberGuard modules" data-point-count="1400"></canvas><canvas class="labels" id="labels" aria-hidden="true"></canvas></div><svg class="connectors" id="connectors" aria-hidden="true" preserveAspectRatio="none">__CONNECTOR_MARKS__</svg><nav class="module-layer" aria-label="Security modules">__MODULE_CARDS__</nav><div class="tip" id="tip"></div><div class="foot">HOLOGRAPHIC EARTH · DECORATIVE SURFACE POINTS: 1,400 · SIX MODULE NODES</div></div><script>
const CFG=__CONFIG__;
const earth=document.getElementById('earth'), labels=document.getElementById('labels'), stage=document.getElementById('stage'), tip=document.getElementById('tip'), lctx=labels.getContext('2d'), connectorSvg=document.getElementById('connectors');
const reduce=matchMedia('(prefers-reduced-motion: reduce)').matches;
// Simplified Natural Earth-like coastline paths: lon/lat pairs, drawn locally into the sphere texture.
const land=[
[[-168,72],[-150,70],[-140,61],[-130,55],[-126,49],[-123,42],[-117,32],[-111,28],[-106,23],[-98,19],[-90,19],[-86,21],[-83,25],[-81,30],[-77,34],[-75,40],[-70,44],[-65,48],[-59,53],[-61,58],[-68,60],[-74,58],[-80,62],[-88,65],[-98,68],[-110,72],[-125,74],[-140,72],[-153,73]],
[[-74,60],[-60,60],[-46,65],[-38,72],[-42,80],[-53,83],[-62,80],[-68,74]],
[[-81,12],[-75,10],[-70,8],[-63,10],[-58,7],[-51,3],[-48,-3],[-45,-10],[-39,-15],[-43,-23],[-49,-29],[-53,-37],[-60,-48],[-67,-55],[-72,-48],[-75,-38],[-72,-27],[-77,-17],[-80,-5]],
[[-18,36],[-6,37],[10,37],[22,33],[33,30],[34,21],[42,12],[51,11],[49,2],[43,-11],[39,-20],[32,-29],[20,-35],[16,-31],[12,-18],[7,-5],[2,5],[-5,5],[-9,14],[-16,20]],
[[-10,36],[-9,44],[-5,48],[0,50],[4,55],[12,55],[19,59],[26,66],[34,70],[48,69],[58,73],[74,72],[90,72],[105,69],[118,63],[130,55],[140,50],[150,59],[160,60],[170,56],[178,52],[170,45],[160,43],[152,46],[145,43],[139,38],[132,34],[126,38],[122,30],[120,23],[114,21],[108,16],[104,10],[98,8],[94,16],[88,21],[82,21],[77,8],[72,8],[68,23],[60,25],[54,27],[49,30],[44,35],[38,37],[32,41],[27,44],[22,42],[18,46],[14,45],[10,42],[4,43],[0,40],[-5,36]],
[[112,-11],[129,-12],[137,-16],[146,-19],[153,-27],[150,-36],[143,-39],[137,-35],[130,-33],[122,-29],[115,-22]],
[[47,-13],[50,-16],[49,-24],[46,-25],[44,-19]],
[[130,31],[135,34],[141,40],[145,44],[142,37],[138,34]],
[[-8,50],[-5,55],[-3,58],[-6,59],[-8,55]],
[[-180,-70],[-150,-72],[-120,-70],[-90,-73],[-60,-70],[-30,-74],[0,-71],[30,-74],[60,-70],[90,-73],[120,-70],[150,-72],[180,-70],[180,-90],[-180,-90]]
];
const inside=(lon,lat,poly)=>{let hit=false;for(let i=0,j=poly.length-1;i<poly.length;j=i++){let xi=poly[i][0],yi=poly[i][1],xj=poly[j][0],yj=poly[j][1];if(((yi>lat)!=(yj>lat))&&(lon<(xj-xi)*(lat-yi)/(yj-yi)+xi))hit=!hit}return hit};
const landAt=(lon,lat)=>land.some(poly=>inside(lon,lat,poly));
function geoCanvas(){const c=document.createElement('canvas');c.width=2048;c.height=1024;const x=c.getContext('2d');x.fillStyle='#071c31';x.fillRect(0,0,c.width,c.height);const X=lon=>(lon+180)/360*c.width,Y=lat=>(90-lat)/180*c.height;
 x.strokeStyle='rgba(67,181,236,.13)';x.lineWidth=1;for(let lon=-180;lon<=180;lon+=15){x.beginPath();x.moveTo(X(lon),0);x.lineTo(X(lon),c.height);x.stroke()}for(let lat=-75;lat<=75;lat+=15){x.beginPath();x.moveTo(0,Y(lat));x.lineTo(c.width,Y(lat));x.stroke()}
 for(const p of land){x.beginPath();p.forEach(([lon,lat],i)=>i?x.lineTo(X(lon),Y(lat)):x.moveTo(X(lon),Y(lat)));x.closePath();x.fillStyle='rgba(10,94,137,.58)';x.fill();x.strokeStyle='rgba(69,214,255,.8)';x.lineWidth=2.1;x.shadowColor='#20bfff';x.shadowBlur=9;x.stroke();x.shadowBlur=0}
 // Dense but restrained internal mesh segments are clipped to land, keeping coastlines as the contour.
 x.save();for(const p of land){x.beginPath();p.forEach(([lon,lat],i)=>i?x.lineTo(X(lon),Y(lat)):x.moveTo(X(lon),Y(lat)));x.closePath();x.clip();x.strokeStyle='rgba(72,201,242,.24)';x.lineWidth=1;for(let lat=-60;lat<=75;lat+=5){x.beginPath();x.moveTo(0,Y(lat));x.lineTo(c.width,Y(lat));x.stroke()}for(let lon=-180;lon<=180;lon+=7){x.beginPath();x.moveTo(X(lon),0);x.lineTo(X(lon),c.height);x.stroke()}}x.restore();
 // Deterministic texture lights; separate 3D point geometry below supplies 1,400 independent surface points.
 for(let i=0;i<1700;i++){const lat=90-180*(i+.5)/1700,lon=((i*137.507764+180)%360)-180;if(landAt(lon,lat)){x.fillStyle=i%7===0?'rgba(136,239,255,.95)':'rgba(64,190,239,.62)';x.fillRect(X(lon)-1,Y(lat)-1,2,2)}}
 // Interconnected digital routes inside each landmass.
 x.save();x.strokeStyle='rgba(75,205,255,.4)';x.lineWidth=1.25;x.shadowColor='#29bfff';x.shadowBlur=5;for(const p of land){x.beginPath();let n=0;for(let lat=-50;lat<=75;lat+=12){for(let lon=-175;lon<=175;lon+=18){if(landAt(lon,lat)){if(n++%2===0){x.moveTo(X(lon),Y(lat));x.lineTo(X(Math.min(179,lon+10)),Y(lat+4))}}}}x.stroke()}x.restore();return c}
const texture=geoCanvas();
const gl=earth.getContext('webgl',{alpha:true,antialias:true,depth:true,powerPreference:'low-power'});
let failed=false;
function shader(type,src){const s=gl.createShader(type);gl.shaderSource(s,src);gl.compileShader(s);if(!gl.getShaderParameter(s,gl.COMPILE_STATUS))throw new Error(gl.getShaderInfoLog(s));return s}
function program(vs,fs){const p=gl.createProgram();gl.attachShader(p,shader(gl.VERTEX_SHADER,vs));gl.attachShader(p,shader(gl.FRAGMENT_SHADER,fs));gl.linkProgram(p);if(!gl.getProgramParameter(p,gl.LINK_STATUS))throw new Error(gl.getProgramInfoLog(p));return p}
const rotGLSL='vec3 rot(vec3 p,float a,float t){float c=cos(a),s=sin(a);p=vec3(c*p.x+s*p.z,p.y,-s*p.x+c*p.z);float ct=cos(t),st=sin(t);p=vec3(p.x,ct*p.y-st*p.z,st*p.y+ct*p.z);float cr=cos(.14),sr=sin(.14);return vec3(cr*p.x-sr*p.y,sr*p.x+cr*p.y,p.z);}';
const sphereP=program(`attribute vec3 p;attribute vec2 uv;uniform float a;uniform float t;uniform float aspect;varying vec2 v;varying vec3 n;${rotGLSL}void main(){vec3 q=rot(p,a,t);n=q;v=uv;float d=3.2-q.z;gl_Position=vec4(q.x*1.9/d/aspect,q.y*1.9/d,1.02-.202/d,1.0);}`,`precision mediump float;uniform sampler2D map;varying vec2 v;varying vec3 n;void main(){vec3 tex=texture2D(map,v).rgb;float light=.62+.38*max(0.0,dot(normalize(n),normalize(vec3(-.5,.35,1.0))));float edge=pow(1.0-abs(n.z),2.8);vec3 base=vec3(.012,.055,.105);vec3 col=mix(base,tex,0.92)*light;col+=vec3(.015,.16,.24)*edge;gl_FragColor=vec4(col,1.0);}`);
const lineP=program(`attribute vec3 p;uniform float a;uniform float t;uniform float aspect;${rotGLSL}void main(){vec3 q=rot(p,a,t);float d=3.2-q.z;gl_Position=vec4(q.x*1.9/d/aspect,q.y*1.9/d,1.02-.202/d,1.0);}`,`precision mediump float;uniform vec4 color;void main(){gl_FragColor=color;}`);
const pointP=program(`attribute vec3 p;attribute float land;attribute float size;uniform float a;uniform float t;uniform float aspect;varying float vland;${rotGLSL}void main(){vec3 q=rot(p,a,t);vland=land;float d=3.2-q.z;gl_Position=vec4(q.x*1.9/d/aspect,q.y*1.9/d,1.02-.202/d,1.0);gl_PointSize=size;}`,`precision mediump float;varying float vland;void main(){vec2 d=gl_PointCoord-.5;float r=length(d);if(r>.5)discard;float glow=1.0-smoothstep(.12,.5,r);vec3 c=mix(vec3(.18,.58,.78),vec3(.34,.94,1.0),vland);gl_FragColor=vec4(c,glow*(.54+.42*vland));}`);
function buffer(data,size,attr,p,usage){const b=gl.createBuffer();gl.bindBuffer(usage||gl.ARRAY_BUFFER,b);gl.bufferData(usage||gl.ARRAY_BUFFER,data,gl.STATIC_DRAW);if(attr){gl.bindBuffer(gl.ARRAY_BUFFER,b);const loc=gl.getAttribLocation(p,attr);gl.enableVertexAttribArray(loc);gl.vertexAttribPointer(loc,size,gl.FLOAT,false,0,0)}return b}
function sphereGeometry(){const v=[],uv=[],idx=[],latN=56,lonN=112;for(let y=0;y<=latN;y++){let lat=-Math.PI/2+Math.PI*y/latN;for(let x=0;x<=lonN;x++){let lon=-Math.PI+Math.PI*2*x/lonN,cl=Math.cos(lat);v.push(cl*Math.sin(lon),Math.sin(lat),cl*Math.cos(lon));uv.push(x/lonN,1-y/latN)}}for(let y=0;y<latN;y++)for(let x=0;x<lonN;x++){let i=y*(lonN+1)+x,j=i+lonN+1;idx.push(i,j,i+1,i+1,j,j+1)}return{v:new Float32Array(v),uv:new Float32Array(uv),idx:new Uint16Array(idx)}}
const sg=sphereGeometry();const sp=buffer(sg.v,3,'p',sphereP),su=buffer(sg.uv,2,'uv',sphereP);const ib=gl.createBuffer();gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,ib);gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,sg.idx,gl.STATIC_DRAW);
const tex=gl.createTexture();gl.bindTexture(gl.TEXTURE_2D,tex);gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,texture);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR);gl.generateMipmap(gl.TEXTURE_2D);
const N=1400,golden=Math.PI*(3-Math.sqrt(5)),pts=[],lands=[],sizes=[];for(let i=0;i<N;i++){let y=1-2*(i+.5)/N,r=Math.sqrt(1-y*y),th=golden*i,x=Math.cos(th)*r,z=Math.sin(th)*r,lat=Math.asin(y)*180/Math.PI,lon=Math.atan2(x,z)*180/Math.PI;pts.push(x,y,z);lands.push(landAt(lon,lat)?1:0);sizes.push(lands[i]?3.2:2.05)}const pointBuffer=buffer(new Float32Array(pts),3,'p',pointP),landBuffer=buffer(new Float32Array(lands),1,'land',pointP),sizeBuffer=buffer(new Float32Array(sizes),1,'size',pointP);
const mesh=[];for(let lat=-75;lat<=75;lat+=15){for(let lon=-180;lon<180;lon+=3){let la=lat*Math.PI/180,lo=lon*Math.PI/180,lb=(lon+3)*Math.PI/180;mesh.push(Math.cos(la)*Math.sin(lo),Math.sin(la),Math.cos(la)*Math.cos(lo),Math.cos(la)*Math.sin(lb),Math.sin(la),Math.cos(la)*Math.cos(lb))}}for(let lon=-180;lon<180;lon+=15){for(let lat=-87;lat<87;lat+=3){let lo=lon*Math.PI/180,la=lat*Math.PI/180,lb=(lat+3)*Math.PI/180;mesh.push(Math.cos(la)*Math.sin(lo),Math.sin(la),Math.cos(la)*Math.cos(lo),Math.cos(lb)*Math.sin(lo),Math.sin(lb),Math.cos(lb)*Math.cos(lo))}}const meshCount=mesh.length/3,meshBuffer=buffer(new Float32Array(mesh),3,'p',lineP);
const modulePos=[];for(const m of CFG.modules){let la=m.lat*Math.PI/180,lo=m.lon*Math.PI/180;modulePos.push([Math.cos(la)*Math.sin(lo),Math.sin(la),Math.cos(la)*Math.cos(lo),m])}const moduleVertices=[];modulePos.forEach(q=>moduleVertices.push(q[0],q[1],q[2]));const moduleBuffer=buffer(new Float32Array(moduleVertices),3,'p',pointP),moduleLand=buffer(new Float32Array(modulePos.map(()=>1)),1,'land',pointP),moduleSizes=buffer(new Float32Array(modulePos.map(()=>9)),1,'size',pointP);
// Land network links are texture-mapped so they rotate exactly with the coastlines and point field.
function layoutConnectors(){const sr=stage.getBoundingClientRect(),w=sr.width,h=sr.height;if(!w||!h)return;connectorSvg.setAttribute('viewBox',`0 0 ${w} ${h}`);const radius=Math.min(w*.255,h*.31),cx=w/2,cy=h*.57,anchors={FP:[cx-radius*.70,cy-radius*.55],PM:[cx-radius*.96,cy],NM:[cx-radius*.70,cy+radius*.55],BM:[cx+radius*.70,cy-radius*.55],AI:[cx+radius*.96,cy],PR:[cx+radius*.70,cy+radius*.55]};for(const m of CFG.modules){const [tx,ty]=anchors[m.short]||[cx,cy],card=document.querySelector(`[data-module-short="${m.short}"]`),path=document.getElementById(`connector-line-${m.short}`),dot=document.getElementById(`connector-end-${m.short}`);if(!card||!path||!dot)continue;const r=card.getBoundingClientRect(),left=r.left-sr.left,top=r.top-sr.top,right=left+r.width,cardY=top+r.height/2,fromLeft=(left+r.width/2)<cx,sx=fromLeft?right:left,dir=fromLeft?1:-1;path.setAttribute('d',`M ${sx} ${cardY} C ${sx+dir*26} ${cardY}, ${tx-dir*24} ${ty}, ${tx} ${ty}`);dot.setAttribute('cx',tx);dot.setAttribute('cy',ty)}}
function size(){const d=Math.min(devicePixelRatio||1,1.5),r=stage.getBoundingClientRect();for(const c of [earth,labels]){c.width=Math.round(r.width*d);c.height=Math.round(r.height*d);c.style.width=r.width+'px';c.style.height=r.height+'px'}gl.viewport(0,0,earth.width,earth.height);layoutConnectors()}new ResizeObserver(size).observe(stage);size();
const getLoc=(p,n)=>gl.getUniformLocation(p,n);const uSphere={a:getLoc(sphereP,'a'),t:getLoc(sphereP,'t'),aspect:getLoc(sphereP,'aspect'),map:getLoc(sphereP,'map')},uLine={a:getLoc(lineP,'a'),t:getLoc(lineP,'t'),aspect:getLoc(lineP,'aspect'),color:getLoc(lineP,'color')},uPoint={a:getLoc(pointP,'a'),t:getLoc(pointP,'t'),aspect:getLoc(pointP,'aspect')};
function attr(p,b,name,n){gl.bindBuffer(gl.ARRAY_BUFFER,b);let l=gl.getAttribLocation(p,name);gl.enableVertexAttribArray(l);gl.vertexAttribPointer(l,n,gl.FLOAT,false,0,0)}
function draw(){if(failed)return;const w=earth.width,h=earth.height,d=Math.min(devicePixelRatio||1,1.5),aspect=w/h,angle=reduce?-1.45:performance.now()*.00012-1.45,tilt=-.42;gl.clearColor(0,0,0,0);gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);gl.enable(gl.DEPTH_TEST);gl.depthFunc(gl.LEQUAL);gl.enable(gl.BLEND);gl.blendFunc(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA);
 gl.useProgram(sphereP);attr(sphereP,sp,'p',3);attr(sphereP,su,'uv',2);gl.uniform1f(uSphere.a,angle);gl.uniform1f(uSphere.t,tilt);gl.uniform1f(uSphere.aspect,aspect);gl.activeTexture(gl.TEXTURE0);gl.bindTexture(gl.TEXTURE_2D,tex);gl.uniform1i(uSphere.map,0);gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,ib);gl.drawElements(gl.TRIANGLES,sg.idx.length,gl.UNSIGNED_SHORT,0);
 gl.useProgram(lineP);attr(lineP,meshBuffer,'p',3);gl.uniform1f(uLine.a,angle);gl.uniform1f(uLine.t,tilt);gl.uniform1f(uLine.aspect,aspect);gl.uniform4f(uLine.color,.20,.72,.93,.2);gl.drawArrays(gl.LINES,0,meshCount);
 gl.useProgram(pointP);attr(pointP,pointBuffer,'p',3);attr(pointP,landBuffer,'land',1);attr(pointP,sizeBuffer,'size',1);gl.uniform1f(uPoint.a,angle);gl.uniform1f(uPoint.t,tilt);gl.uniform1f(uPoint.aspect,aspect);gl.drawArrays(gl.POINTS,0,N);
 attr(pointP,moduleBuffer,'p',3);attr(pointP,moduleLand,'land',1);attr(pointP,moduleSizes,'size',1);gl.drawArrays(gl.POINTS,0,modulePos.length);
 if(!reduce)requestAnimationFrame(draw)}
if(!gl){stage.classList.add('error');stage.querySelector('.foot').textContent='WEBGL UNAVAILABLE · ENABLE HARDWARE ACCELERATION TO VIEW THE ROTATING GLOBE';}else{try{draw()}catch(e){stage.classList.add('error');stage.querySelector('.foot').textContent='GLOBE RENDERER ERROR · '+e.message;console.error(e)}}
</script></body></html>'''.replace("__CONFIG__", config).replace("__MODULE_CARDS__", module_cards).replace("__CONNECTOR_MARKS__", connector_marks)


st.markdown("""
<style>
:root{color-scheme:dark;--ink:#d9e9f6;--muted:#7c96ad;--cyan:#52d8ff;--line:rgba(87,171,225,.19)}
.stApp{background:radial-gradient(ellipse at 52% 26%,#0b1d31 0,#060d17 48%,#03070d 100%);color:var(--ink)}
.stApp:before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;opacity:.22;background-image:linear-gradient(rgba(54,126,188,.12) 1px,transparent 1px),linear-gradient(90deg,rgba(54,126,188,.1) 1px,transparent 1px),radial-gradient(circle,rgba(72,174,255,.35) 1px,transparent 1.5px);background-size:72px 72px,72px 72px,24px 24px;mask-image:linear-gradient(transparent,#000 12%,#000 90%,transparent)}
.block-container{position:relative;z-index:1;max-width:1500px;padding-top:1.1rem;padding-bottom:2rem}
header[data-testid="stHeader"]{background:transparent} [data-testid="stSidebar"]{background:#07111d;border-right:1px solid var(--line)}
div[data-testid="stButton"]>button{background:linear-gradient(145deg,#0b2032,#081522)!important;color:#c8e3f5!important;border:1px solid rgba(82,177,235,.32)!important;border-radius:9px!important;min-height:40px;white-space:normal;line-height:1.25;transition:border-color .18s,box-shadow .18s,transform .18s}div[data-testid="stButton"]>button:hover{border-color:#58cfff!important;color:#effbff!important;box-shadow:0 0 16px rgba(37,160,233,.14);transform:translateY(-1px)}div[data-testid="stButton"]>button:focus-visible{outline:2px solid #8ae5ff!important;outline-offset:2px}div[data-testid="stButton"]>button[kind="primary"]{background:linear-gradient(135deg,#0b5684,#0a3150)!important;border-color:#42bfff!important}
button[data-testid^="stBaseButton-"]{background:linear-gradient(145deg,#0b2032,#081522)!important;background-color:#081522!important;color:#c8e3f5!important;border:1px solid rgba(82,177,235,.42)!important;opacity:1!important}button[data-testid^="stBaseButton-"]>div,button[data-testid^="stBaseButton-"] span{color:#c8e3f5!important;opacity:1!important}button[data-testid^="stBaseButton-"]:hover{color:#effbff!important;background:linear-gradient(145deg,#123b59,#0a2438)!important;border-color:#58cfff!important;box-shadow:0 0 16px rgba(37,160,233,.2)}button[data-testid^="stBaseButton-"]:focus-visible{outline:2px solid #8ae5ff!important;outline-offset:3px;box-shadow:0 0 0 4px rgba(73,210,255,.2)!important}button[data-testid="stBaseButton-primary"]{background:linear-gradient(135deg,#0b5684,#0a3150)!important;border-color:#42bfff!important}button[data-testid="stBaseButton-secondary"]{background:linear-gradient(145deg,#0b2032,#081522)!important;color:#c8e3f5!important}
/* Black custom pointer with a cyan edge remains legible over the dark command center. */
body,.stApp,.stApp button,.stApp a,.stApp [role="button"]{cursor:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='28' height='34' viewBox='0 0 28 34'%3E%3Cpath d='M3 2v25l7-6 5 10 4-2-5-10h9z' fill='%23050b12' stroke='%236ce7ff' stroke-width='2' stroke-linejoin='round'/%3E%3C/svg%3E") 3 2,auto!important}.stApp input,.stApp textarea{cursor:text!important}
h1,h2,h3{letter-spacing:-.025em} .cg-brand{color:#dff7ff;font-family:Bahnschrift,"Aptos Display","Segoe UI",sans-serif;font-size:1.38rem;font-weight:700;letter-spacing:.17em;text-shadow:0 0 16px rgba(60,190,255,.17)}.cg-kicker{color:#78a8c9;font-size:.66rem;letter-spacing:.21em;text-transform:uppercase;margin-top:.18rem}
.topline{border-bottom:1px solid var(--line);padding:0 0 1rem;margin-bottom:1rem}.status-strip{display:flex;gap:10px;flex-wrap:wrap;margin:.55rem 0 1rem}.chip{border:1px solid var(--line);background:rgba(9,24,40,.72);border-radius:8px;padding:8px 11px;color:#a9c2d6;font-size:.72rem}.chip b{color:#e3f5ff;margin-left:4px}.green{--tone:#49e7aa}.cyan{--tone:#53d8ff}.amber{--tone:#ffc36a}.red{--tone:#ff667e}.violet{--tone:#bd9cff}.muted{--tone:#8295a5}
.visual-frame{position:relative;border:1px solid rgba(82,177,235,.25);border-radius:16px;overflow:hidden;background:radial-gradient(ellipse at 50% 48%,rgba(13,57,94,.38),rgba(4,13,23,.9) 68%);box-shadow:inset 0 0 50px rgba(14,117,204,.07),0 18px 60px rgba(0,0,0,.18);padding:12px 12px 3px}
.visual-frame:before{content:"";position:absolute;inset:0;pointer-events:none;background:repeating-linear-gradient(0deg,transparent 0 5px,rgba(102,193,255,.035) 6px,transparent 7px);opacity:.6}
.frame-head{position:absolute;left:22px;top:17px;color:#8cb2ce;font-size:.65rem;letter-spacing:.16em;z-index:2}.frame-live{position:absolute;right:22px;top:17px;color:#69e5b1;font-size:.65rem;letter-spacing:.12em;z-index:2}.frame-live:before{content:"";display:inline-block;width:6px;height:6px;background:#54f1ae;border-radius:50%;margin-right:7px;box-shadow:0 0 8px #54f1ae}
.globe{display:block;width:100%;height:auto;max-height:520px;margin:auto}
.section-label{color:#7eb3d4;font-size:.68rem;letter-spacing:.15em;text-transform:uppercase;margin:1rem 0 .4rem}.panel{border:1px solid var(--line);border-radius:12px;background:linear-gradient(145deg,rgba(10,25,40,.88),rgba(5,14,24,.91));padding:14px 16px;min-height:94px}.panel-title{color:#d9f1ff;font-size:.88rem;font-weight:600}.panel-label{color:var(--muted);font-size:.66rem;letter-spacing:.1em;text-transform:uppercase}.panel-value{font-size:1.22rem;font-weight:650;margin-top:5px;color:#e5f6ff}.panel-note{font-size:.72rem;color:#8fa9bf;margin-top:3px}.tone{color:var(--tone)}.eventbox{border:1px solid var(--line);border-radius:12px;background:rgba(6,16,27,.82);padding:12px 15px;margin:.4rem 0}.eventbox strong{color:#dcf4ff}.small-muted{color:#829bb0;font-size:.75rem}.risk-banner{border-left:3px solid #ff667e;background:rgba(111,20,38,.17);padding:12px 15px;border-radius:0 9px 9px 0}.timeline-dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--tone);box-shadow:0 0 8px var(--tone);margin-right:7px}
.file-scan{position:relative;display:grid;grid-template-columns:repeat(8,minmax(24px,1fr));gap:9px;overflow:hidden;border:1px solid var(--line);border-radius:11px;padding:15px;background:rgba(3,13,22,.72);margin:12px 0}.file-icon{height:43px;border:1px solid rgba(83,190,237,.35);border-radius:5px;background:linear-gradient(145deg,rgba(24,78,112,.45),rgba(8,27,43,.8));position:relative}.file-icon:before{content:"";position:absolute;left:7px;top:9px;width:9px;height:9px;border-top:1px solid #8be7ff;border-right:1px solid #8be7ff}.file-icon:after{content:"";position:absolute;left:7px;right:7px;bottom:8px;height:2px;background:rgba(96,205,243,.6);box-shadow:0 -5px 0 rgba(96,205,243,.28)}.file-scan:after{content:"";position:absolute;top:0;bottom:0;left:-2px;width:2px;background:#6feaff;box-shadow:0 0 13px 3px rgba(62,215,255,.72);animation:filebeam 4.2s ease-in-out infinite}.file-scan.alert .file-icon:nth-child(3n){border-color:rgba(255,97,121,.65);background:rgba(110,23,41,.26)}.ai-wave{height:75px;display:flex;align-items:center;gap:6px;padding:8px 12px;border:1px solid rgba(180,143,255,.25);border-radius:10px;background:rgba(24,13,47,.24);margin:12px 0}.ai-wave i{display:block;flex:1;height:var(--h);min-height:8px;border-radius:3px;background:linear-gradient(0deg,rgba(129,97,230,.35),#be9cff);opacity:.72;transform-origin:center;animation:wave 1.8s ease-in-out infinite alternate;animation-delay:var(--d)}.ai-wave.unusual i{background:linear-gradient(0deg,rgba(222,105,255,.38),#e4a2ff)}.inactive-visual{border:1px dashed rgba(130,149,165,.32);border-radius:11px;padding:18px;text-align:center;color:#8398a9;background:rgba(8,17,27,.55);margin:12px 0;font-size:.76rem;letter-spacing:.04em}.privacy-shield{width:52px;height:58px;margin:14px auto;border:1px solid rgba(91,207,255,.58);border-radius:18px 18px 23px 23px;display:grid;place-items:center;color:#76e3ff;font-size:23px;box-shadow:0 0 20px rgba(50,181,255,.1)}
@keyframes filebeam{0%,100%{left:2%}50%{left:98%}}@keyframes wave{from{transform:scaleY(.45);opacity:.48}to{transform:scaleY(1);opacity:.9}}
@media(max-width:850px){.globe{min-height:330px}.visual-frame{padding:18px 3px 0}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;scroll-behavior:auto!important;transition:none!important}}
</style>
""", unsafe_allow_html=True)


events = get_recent_events(100)
features, ai_result, risk_result = analyze(events)
selected = st.query_params.get("module", "")
if selected not in MODULES:
    selected = ""
status = risk_result["status"]
event_data = event_rows(events)
last_update = datetime.now().astimezone().strftime("%H:%M:%S %Z")

st.markdown(f'''<div class="topline"><div class="cg-brand">CYBER GUARD</div>
<div class="cg-kicker">AI multi-threat early warning · local defensive monitoring</div></div>
<div class="status-strip"><div class="chip">SYSTEM RISK <b class="{risk_color(status)}">{escape(status)}</b></div>
<div class="chip">RISK SCORE <b>{risk_result["score"]}/100</b></div><div class="chip">RECORDED EVENTS <b>{len(events)}</b></div>
<div class="chip">AI ANALYSIS <b class="{'amber' if ai_result['prediction'] == -1 else 'violet'}">{'UNUSUAL PATTERN' if ai_result['prediction'] == -1 else 'ANALYZED'}</b></div>
<div class="chip">SCAN <b class="cyan">READY CHECK</b></div><div class="chip">UPDATED <b>{escape(last_update)}</b></div></div>''', unsafe_allow_html=True)

if selected:
    if st.button("← Back to globe", key="back_globe"):
        st.query_params.clear()
        st.rerun()
    st.markdown(f'<div class="section-label">MODULE DETAIL · {escape(selected)}</div>', unsafe_allow_html=True)
    state, color = module_state(selected, events, ai_result)
    st.markdown(f'<div class="panel"><div class="panel-title">{escape(selected)}</div><div class="panel-note"><span class="{color}">● {escape(state)}</span></div></div>', unsafe_allow_html=True)
    if selected == "File Protection":
        st.write("Uses recorded file-system events and the existing mass-activity rule. The app does not start the file watcher itself.")
        has_alert = any(e[2] == "SECURITY_ALERT" for e in events)
        file_icons = "".join('<span class="file-icon"></span>' for _ in range(16))
        st.markdown(f'<div class="file-scan {"alert" if has_alert else ""}" aria-label="Decorative file activity scan visualization">{file_icons}</div><div class="small-muted">VISUAL SCAN LAYER · recorded file-event feed is shown below</div>', unsafe_allow_html=True)
        file_events = [e for e in event_data if e["Module"] == "File Protection"]
        if st.button("Run safe file activity demo", type="primary", key="detail_sim"):
            with st.status("Running the harmless file demo in the designated test folder…", expanded=True) as progress:
                try:
                    simulate_file_activity()
                    time.sleep(0.2)
                    progress.update(label="Safe demo finished", state="complete", expanded=False)
                    st.session_state["last_demo"] = datetime.now().isoformat(timespec="seconds")
                    st.session_state["demo_message"] = "The safe file activity demo completed. Database events appear only if the file monitor is running."
                except Exception as exc:
                    progress.update(label="Safe demo failed", state="error", expanded=True)
                    st.error(f"Simulation error: {exc}")
                st.rerun()
        if st.session_state.get("demo_message"):
            st.info("DEMO · " + st.session_state["demo_message"])
        st.markdown("#### Recent file events")
        if file_events:
            st.dataframe(pd.DataFrame([{k: row[k] for k in ("Time", "Event", "Severity", "Details", "File")} for row in file_events[:20]]), use_container_width=True, hide_index=True)
            with st.expander("Inspect full recorded paths"):
                st.dataframe(pd.DataFrame([{ "Time": row["Time"], "Full path": row["Full path"]} for row in file_events[:20]]), use_container_width=True, hide_index=True)
        else:
            st.caption("No file activity is recorded yet. Start file_monitor.py in a separate terminal to collect events.")
    elif selected == "AI Analysis":
        st.markdown(f'<div class="status-strip"><div class="chip">PREDICTION <b class="violet">{"UNUSUAL PATTERN (-1)" if ai_result["prediction"] == -1 else "WITHIN BASELINE (1)"}</b></div><div class="chip">ANOMALY SCORE <b>{ai_result["anomaly_score"]:.4f}</b></div></div>', unsafe_allow_html=True)
        heights = [18, 28, 40, 22, 52, 31, 44, 25, 58, 32, 46, 20, 38, 27, 49, 24]
        bars = "".join(f'<i style="--h:{h}px;--d:{i * .07:.2f}s"></i>' for i, h in enumerate(heights))
        st.markdown(f'<div class="ai-wave {"unusual" if ai_result["prediction"] == -1 else ""}" aria-label="Animated visualization of the current AI result">{bars}</div>', unsafe_allow_html=True)
        st.write("Isolation Forest result from the existing local model, evaluated against the recorded event features below. An unusual pattern is an indicator for review, not proof of malware.")
        st.json({"events": features[0], "modified": features[1], "deleted": features[2], "renamed": features[3], "created": features[4], "security_alerts": features[5], "high_risk": features[6], "events_per_minute": features[7]})
    elif selected == "Behavior Monitor":
        st.write("No keyboard input is captured, stored, or displayed. The AI analysis uses aggregate file-event features only; a separate input-behavior detector is not configured.")
        st.markdown("<div class='panel'><div class='panel-title'>Aggregate event feature trace</div><div class='panel-note'>Recorded file events · no keystroke data</div></div>", unsafe_allow_html=True)
        st.bar_chart(pd.DataFrame({"Feature value": features}, index=["Events", "Modified", "Deleted", "Renamed", "Created", "Alerts", "High risk", "Rate/min"]))
    elif selected == "Privacy Monitor":
        st.markdown('<div class="privacy-shield" aria-hidden="true">◇</div>', unsafe_allow_html=True)
        st.write("The existing Windows privacy helper can read webcam permission registry settings. It does not verify current camera use, activate a camera, or capture media; no live permission result is currently stored in the event database.")
    elif selected in ("Process Monitor", "Network Monitor"):
        st.markdown(f'<div class="inactive-visual">{escape(selected.upper())}<br><span style="font-size:.65rem">NO TELEMETRY COLLECTED · BACKEND NOT CONFIGURED</span></div>', unsafe_allow_html=True)
        st.info("This monitor is not implemented in the current backend. No processes or network connections are being inspected, and no demo detections are shown.")
    st.markdown("#### Latest related records")
    related = [row for row in event_data if row["Module"] == selected]
    if related:
        st.dataframe(pd.DataFrame([{k: row[k] for k in ("Time", "Event", "Severity", "Details", "File")} for row in related[:12]]), use_container_width=True, hide_index=True)
    else:
        st.caption("No related database events.")
    st.stop()

components.html(globe_markup(events, ai_result), height=520, scrolling=False)
st.caption("Every module is labeled on the globe. Use the module navigation below to open its details. The globe shows internal components, not attacker locations or external network activity.")

action_cols = st.columns(3)
with action_cols[0]:
    if st.button("↻  Run readiness scan", use_container_width=True, type="primary"):
        with st.status("Checking configured modules and current recorded data…", expanded=True) as scan:
            findings = []
            for name in MODULES:
                state, _ = module_state(name, events, ai_result)
                scan.write(f"{name}: {state}")
                findings.append((name, state))
                time.sleep(.18)
            scan.update(label="Readiness check complete", state="complete", expanded=False)
        st.session_state["scan_summary"] = findings
with action_cols[1]:
    if st.button("📁  Open File Protection", use_container_width=True):
        st.query_params["module"] = "File Protection"
        st.rerun()
with action_cols[2]:
    if st.button("⟳  Refresh records", use_container_width=True):
        st.rerun()
st.caption("Readiness check reports configured capabilities and current records; unavailable modules are not marked as scanned.")

overview = st.columns(4)
with overview[0]:
    st.markdown(f'<div class="panel"><div class="panel-label">OVERALL RISK</div><div class="panel-value {risk_color(status)}">{escape(status)}</div><div class="panel-note">Rule-based score · {risk_result["score"]}/100</div></div>', unsafe_allow_html=True)
with overview[1]:
    st.markdown(f'<div class="panel"><div class="panel-label">AI SIGNAL</div><div class="panel-value {"amber" if ai_result["prediction"] == -1 else "violet"}">{"Unusual pattern" if ai_result["prediction"] == -1 else "Analyzed"}</div><div class="panel-note">Score {ai_result["anomaly_score"]:.4f} · review indicator</div></div>', unsafe_allow_html=True)
with overview[2]:
    st.markdown(f'<div class="panel"><div class="panel-label">RECORDED EVENTS</div><div class="panel-value">{len(events)}</div><div class="panel-note">Latest database records loaded</div></div>', unsafe_allow_html=True)
with overview[3]:
    alerts = [e for e in events if e[2] == "SECURITY_ALERT"]
    alert_text = "Recorded file activity alert" if alerts else "No SECURITY_ALERT record"
    alert_note = str(alerts[0][5]) if alerts else "in latest 100 events"
    st.markdown(f'<div class="panel"><div class="panel-label">ALERT STATE</div><div class="panel-value {"red" if alerts else "green"}">{alert_text}</div><div class="panel-note">{escape(alert_note)}</div></div>', unsafe_allow_html=True)

if "scan_summary" in st.session_state:
    checked = len(st.session_state["scan_summary"])
    available = sum(name in ("File Protection", "AI Analysis") for name, _ in st.session_state["scan_summary"])
    st.info(f"Readiness check complete · {checked} modules reviewed · {available} with current backend analysis. This check reads existing records; it does not start unconfigured monitors.")

st.markdown('<div class="section-label">LATEST RECORDED SECURITY EVENTS</div>', unsafe_allow_html=True)
if event_data:
    for row in event_data[:5]:
        sev = row["Severity"].upper()
        tint = "red" if sev in ("HIGH", "CRITICAL") else "amber" if sev == "MEDIUM" else "green"
        st.markdown(f'<div class="eventbox"><span class="timeline-dot {tint}"></span><strong>{escape(row["Event"])}</strong> <span class="small-muted">· {escape(row["Module"])} · {escape(row["Time"])}</span><br><span class="small-muted">{escape(row["Details"])} · {escape(sev)}</span></div>', unsafe_allow_html=True)
    with st.expander("View event table"):
        st.dataframe(pd.DataFrame([{k: row[k] for k in ("Time", "Event", "Module", "Severity", "Details", "File")} for row in event_data]), use_container_width=True, hide_index=True)
else:
    st.markdown('<div class="panel"><div class="panel-title">No events recorded</div><div class="panel-note">Start the file monitor in a separate terminal, or run the safe file demo from File Protection.</div></div>', unsafe_allow_html=True)

with st.expander("LEARNING MODE · HOW A RESULT IS PRODUCED"):
    st.markdown("**Activity observed → Feature extraction → AI analysis → Risk assessment → Alert or normal result**")
    st.write(f"**Observed:** {len(events)} most recent database records were read. The database has no source field, so historical rows cannot be reliably classified as real or simulated.")
    st.write(f"**Features:** total {features[0]}, modified {features[1]}, deleted {features[2]}, renamed {features[3]}, created {features[4]}, alerts {features[5]}, high-risk {features[6]}, events/min {features[7]}.")
    st.write(f"**AI:** local Isolation Forest returned prediction {ai_result['prediction']} and score {ai_result['anomaly_score']:.4f}. A negative prediction indicates an unusual pattern, not confirmed malicious activity.")
    st.write(f"**Risk:** current rule engine returned {risk_result['status']} at {risk_result['score']}/100 using the latest 50 records. It adds LOW=10, MEDIUM=30, HIGH=60, CRITICAL=100 and caps the total at 100.")
    st.write("**Alert:** only a recorded SECURITY_ALERT event is presented as a file-activity alert. Other events or an AI anomaly by themselves are not proof of an attack.")

st.markdown('<div class="section-label">MODULE NAVIGATION</div>', unsafe_allow_html=True)
nav_cols = st.columns(6)
for col, name in zip(nav_cols, MODULES):
    with col:
        state, _ = module_state(name, events, ai_result)
        if st.button(name, key=f"bottom_{name}", use_container_width=True, help=state):
            st.query_params["module"] = name
            st.rerun()
