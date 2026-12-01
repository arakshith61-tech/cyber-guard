from datetime import datetime
from html import escape
import json
import os
from pathlib import Path
import time
import uuid

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from ai_engine import AIAnomalyEngine
from database import (get_event_count, get_module_statuses, get_monitoring_history,
                      get_recent_event_records, initialize_database, save_ai_analysis,
                      get_demo_event_records)
from demo_lab import (get_demo_history, get_demo_status, report_csv, reset_demo,
                      get_live_file_activity, start_demo, stop_demo)
from feature_engine import extract_features, extract_training_windows
from file_monitor import DEMO_ROOT, get_active_monitor, start_monitor, stop_monitor
from risk_engine import analyze_system
from safe_simulator import simulate_file_activity
from system_monitor import (check_privacy_permissions, is_system_monitoring,
                            network_snapshot, process_snapshot, start_system_monitor,
                            stop_system_monitor)


st.set_page_config(page_title="CyberGuard | Command Center", page_icon="🛡️", layout="wide")
initialize_database()
try:
    _cloud_mode_value = st.secrets.get("CYBERGUARD_CLOUD_MODE", os.environ.get("CYBERGUARD_CLOUD_MODE", "true" if os.name != "nt" else "false"))
except Exception:
    _cloud_mode_value = os.environ.get("CYBERGUARD_CLOUD_MODE", "true" if os.name != "nt" else "false")
CLOUD_MODE = str(_cloud_mode_value).lower() in {"true", "1", "yes"}
if CLOUD_MODE and "_cyberguard_owner_id" not in st.session_state:
    st.session_state["_cyberguard_owner_id"] = uuid.uuid4().hex
demo_owner_id = st.session_state.get("_cyberguard_owner_id") if CLOUD_MODE else "local"

MODULES = [
    "File Protection", "Process Monitor", "Network Monitor",
    "Behavior Monitor", "AI Analysis", "Privacy Monitor",
]
EVENT_MODULE = {
    "CREATED": "File Protection", "MODIFIED": "File Protection",
    "DELETED": "File Protection", "RENAMED": "File Protection",
    "SECURITY_ALERT": "File Protection", "CAMERA_ACCESS": "Privacy Monitor",
    "PROCESS_RESOURCE_SPIKE": "Process Monitor", "NETWORK_CONNECTION_SPIKE": "Network Monitor",
    "BEHAVIOR_ACTIVITY_SPIKE": "Behavior Monitor",
}
NORMAL_DATA = [
    [3, 1, 0, 0, 2, 0, 0, 1.0], [4, 1, 0, 0, 3, 0, 0, 0.8],
    [5, 2, 0, 0, 3, 0, 0, 1.2], [4, 1, 0, 1, 2, 0, 0, 0.7],
    [6, 2, 0, 0, 4, 0, 0, 1.1], [5, 1, 0, 0, 4, 0, 0, 0.9],
    [7, 2, 0, 0, 5, 0, 0, 1.3], [4, 1, 0, 0, 3, 0, 0, 0.8],
    [6, 2, 1, 0, 3, 0, 0, 1.0], [5, 2, 0, 0, 3, 0, 0, 0.9],
]


def analyze(events):
    dashboard_events = [event for event in events
                        if len(event) <= 6 or str(event[6]).upper() != "SIMULATION"]
    engine = AIAnomalyEngine()
    baseline = extract_training_windows(dashboard_events)
    source = "stored ordinary event windows" if baseline else "bundled reference baseline (not enough clean stored windows yet)"
    engine.train(baseline or NORMAL_DATA, baseline_source=source)
    features = extract_features(dashboard_events)
    ai_result = engine.analyze(features)
    save_ai_analysis(features, ai_result)
    risk_result = analyze_system(ai_result)
    return features, ai_result, risk_result


def risk_color(status):
    return {
        "NORMAL": "green", "LOW": "green", "ELEVATED": "amber",
        "HIGH": "red", "CRITICAL": "red",
    }.get(status, "muted")


def _event_epoch(value):
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return (stamp if stamp.tzinfo else stamp.astimezone()).timestamp()
    except (TypeError, ValueError):
        return 0


def event_rows(events):
    result = []
    for event in events:
        event_type = str(event[2])
        path = str(event[3] or "")
        filename = path.replace("\\", "/").split("/")[-1] if path else "—"
        result.append({
            "Time": str(event[1]), "Event": event_type,
            "Module": (str(event[7]) if len(event) > 7 and event[7] else EVENT_MODULE.get(event_type, "System")),
            "Severity": str(event[4] or "INFO"),
            "Details": str(event[5] or ""), "File": filename,
            "Full path": path,
            "Source": str(event[6] if len(event) > 6 else "HISTORICAL"),
        })
    return result


def module_state(name, events, ai_result, module_statuses=None, risk_result=None):
    module_statuses = module_statuses or {}
    persisted = module_statuses.get(name)
    if name == "File Protection":
        if persisted:
            color = "green" if persisted["status"] == "MONITORING" else "amber" if persisted["status"] in {"STOPPED", "LIMITED"} else "cyan"
            return persisted["status"], color
        if risk_result and risk_result["status"] in {"HIGH", "CRITICAL"}:
            return risk_result["status"] + " · RECENT SIGNAL", "red"
        return "READY TO START", "cyan"
    if name in ("Process Monitor", "Network Monitor", "Behavior Monitor"):
        if persisted:
            color = "green" if persisted["status"] in {"MONITORING", "ANALYZING AGGREGATE EVENTS"} else "amber" if persisted["status"] in {"LIMITED", "UNUSUAL ACTIVITY RATE"} else "muted"
            return persisted["status"], color
        return ("READY TO START", "muted")
    if name == "AI Analysis":
        return ("UNUSUAL · REVIEW", "amber") if ai_result["prediction"] == -1 else ("WITHIN BASELINE", "violet")
    if name == "Privacy Monitor":
        if persisted:
            return persisted["status"], "green" if persisted["available"] else "muted"
        return "CHECK NOT RUN", "muted"
    return "NOT AVAILABLE", "muted"


def globe_markup(events, ai_result, module_statuses=None, risk_result=None):
    """Return a self-contained WebGL globe; all geometry stays local to the browser."""
    alert = any(e[2] == "SECURITY_ALERT" and len(e) > 6 and str(e[6]).upper() == "LIVE"
                and _event_epoch(e[1]) >= datetime.now().astimezone().timestamp() - 3600
                for e in events)
    module_points = [
        ("File Protection", "FP", 42, -102), ("Process Monitor", "PM", 52, 8),
        ("Network Monitor", "NM", 24, 115), ("Behavior Monitor", "BM", -23, 135),
        ("AI Analysis", "AI", -18, 22), ("Privacy Monitor", "PR", -24, -140),
    ]
    module_statuses = module_statuses or {}
    module_info = {
        "File Protection": f"{sum(e[2] in ('CREATED', 'MODIFIED', 'DELETED', 'RENAMED', 'SECURITY_ALERT') for e in events)} recent records · safe demo available",
        "Process Monitor": "Monitoring is stopped. Start local monitoring to read process name, PID, CPU and memory.",
        "Network Monitor": "Monitoring is stopped. Start local monitoring to read socket metadata only.",
        "Behavior Monitor": "No keyboard capture · aggregate file-event features only",
        "AI Analysis": f"Local Isolation Forest · anomaly score {ai_result['anomaly_score']:.4f}",
        "Privacy Monitor": "Permission check only · no current camera-use telemetry",
    }
    modules = []
    for name, short, lat, lon in module_points:
        state, color = module_state(name, events, ai_result, module_statuses, risk_result)
        if name in module_statuses:
            module_info[name] = module_statuses[name]["details"]
        elif name == "AI Analysis":
            module_info[name] = f"Isolation Forest score {ai_result['anomaly_score']:.4f} · {ai_result['explanation']}"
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
function layoutConnectors(){const sr=stage.getBoundingClientRect(),w=sr.width,h=sr.height;if(!w||!h)return;connectorSvg.setAttribute('viewBox',`0 0 ${w} ${h}`);const radius=Math.min(w*.255,h*.31),cx=w/2,cy=h*.57,anchors={FP:[cx-radius*.70,cy-radius*.55],PM:[cx-radius*.96,cy],NM:[cx-radius*.70,cy+radius*.55],BM:[cx+radius*.70,cy-radius*.55],AI:[cx+radius*.96,cy],PR:[cx+radius*.70,cy+radius*.55]};for(const m of CFG.modules){const [tx,ty]=anchors[m.short]||[cx,cy],card=document.querySelector(`[data-module-short="${m.short}"]`),path=document.getElementById(`connector-line-${m.short}`),dot=document.getElementById(`connector-end-${m.short}`);if(!card||!path||!dot)continue;const r=card.getBoundingClientRect(),left=r.left-sr.left,top=r.top-sr.top,right=left+r.width,cardY=top+r.height/2,fromLeft=(left+r.width/2)<cx,sx=fromLeft?right:left,dir=fromLeft?1:-1;path.setAttribute('d',`M ${sx} ${cardY} C ${sx+dir*26} ${cardY}, ${tx-dir*24} ${ty}, ${tx} ${ty}`);dot.setAttribute('cx',tx);dot.setAttribute('cy',ty)}}
const gl=earth.getContext('webgl',{alpha:true,antialias:true,depth:true,powerPreference:'low-power'});
let failed=false;
if(!gl){
 stage.classList.add('error');
 stage.querySelector('.foot').textContent='WEBGL UNAVAILABLE · LIGHTWEIGHT HOLOGRAPHIC FALLBACK';
 const ctx=earth.getContext('2d');
 if(ctx){
  const fallbackPoints=[];const fallbackCount=1400,fallbackGolden=Math.PI*(3-Math.sqrt(5));
  for(let i=0;i<fallbackCount;i++){const y=1-2*(i+.5)/fallbackCount,r=Math.sqrt(1-y*y),th=fallbackGolden*i,x=Math.cos(th)*r,z=Math.sin(th)*r,lat=Math.asin(y)*180/Math.PI,lon=Math.atan2(x,z)*180/Math.PI;fallbackPoints.push([x,y,z,landAt(lon,lat)])}
  const fallbackModules=CFG.modules.map(m=>{const lat=m.lat*Math.PI/180,lon=m.lon*Math.PI/180;return [Math.cos(lat)*Math.sin(lon),Math.sin(lat),Math.cos(lat)*Math.cos(lon),m]});
  let fw=0,fh=0,fd=1;
  function fallbackSize(){const r=earth.getBoundingClientRect();fd=Math.min(devicePixelRatio||1,1.5);fw=r.width;fh=r.height;earth.width=Math.round(fw*fd);earth.height=Math.round(fh*fd);earth.style.width=fw+'px';earth.style.height=fh+'px';layoutConnectors()}
  function fallbackDraw(now=performance.now()){
   if(!fw||!fh)fallbackSize();ctx.setTransform(fd,0,0,fd,0,0);ctx.clearRect(0,0,fw,fh);
   const cx=fw/2,cy=fh/2,r=Math.min(fw*.34,fh*.40),angle=reduce?-1.45:now*.00012-1.45,tilt=-.42;
   ctx.save();ctx.beginPath();ctx.ellipse(cx,cy,r,r,0,0,Math.PI*2);ctx.clip();
   const glow=ctx.createRadialGradient(cx-r*.3,cy-r*.4,r*.08,cx,cy,r*1.2);glow.addColorStop(0,'#103b58');glow.addColorStop(.72,'#071c31');glow.addColorStop(1,'#030914');ctx.fillStyle=glow;ctx.fillRect(cx-r,cy-r,2*r,2*r);
   const shift=((angle*180/Math.PI/360)%1)*(2*r);ctx.globalAlpha=.70;ctx.drawImage(texture,cx-r+shift,cy-r,2*r,2*r);ctx.drawImage(texture,cx-3*r+shift,cy-r,2*r,2*r);ctx.globalAlpha=1;
   ctx.strokeStyle='rgba(91,209,255,.21)';ctx.lineWidth=.7;for(let i=1;i<6;i++){const yy=(i/6-.5)*2*r,hh=Math.sqrt(Math.max(0,r*r-yy*yy));ctx.beginPath();ctx.ellipse(cx,cy+yy,hh,Math.max(1,hh*.10),0,0,Math.PI*2);ctx.stroke()}for(let i=0;i<8;i++){ctx.beginPath();ctx.ellipse(cx,cy,r*Math.abs(Math.cos(i*Math.PI/8)),r,0,0,Math.PI*2);ctx.stroke()}
   const project=(x,y,z)=>{const ca=Math.cos(angle),sa=Math.sin(angle),ct=Math.cos(tilt),st=Math.sin(tilt),rx=ca*x+sa*z,rz=-sa*x+ca*z,ry=ct*y-st*rz,depth=st*y+ct*rz;return [cx+rx*r,cy-ry*r,depth]};
   for(const point of fallbackPoints){const [x,y,z,isLand]=point,[px,py,depth]=project(x,y,z);if(depth<=-.03)continue;ctx.globalAlpha=.34+Math.max(0,depth)*.62;ctx.fillStyle=isLand?'#72ecff':'#3699cf';ctx.beginPath();ctx.arc(px,py,isLand?1.35:.85,0,Math.PI*2);ctx.fill()}
   for(const [x,y,z,m] of fallbackModules){const [px,py,depth]=project(x,y,z);if(depth<=-.03)continue;ctx.globalAlpha=.95;ctx.fillStyle=m.color;ctx.shadowColor=m.color;ctx.shadowBlur=12;ctx.beginPath();ctx.arc(px,py,4,0,Math.PI*2);ctx.fill();ctx.shadowBlur=0}
   ctx.restore();ctx.globalAlpha=1;if(!reduce)requestAnimationFrame(fallbackDraw)
  }
  fallbackSize();new ResizeObserver(fallbackSize).observe(stage);fallbackDraw();
 }
}else{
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
function size(){const d=Math.min(devicePixelRatio||1,1.5),r=stage.getBoundingClientRect();for(const c of [earth,labels]){c.width=Math.round(r.width*d);c.height=Math.round(r.height*d);c.style.width=r.width+'px';c.style.height=r.height+'px'}gl.viewport(0,0,earth.width,earth.height);layoutConnectors()}new ResizeObserver(size).observe(stage);size();
const getLoc=(p,n)=>gl.getUniformLocation(p,n);const uSphere={a:getLoc(sphereP,'a'),t:getLoc(sphereP,'t'),aspect:getLoc(sphereP,'aspect'),map:getLoc(sphereP,'map')},uLine={a:getLoc(lineP,'a'),t:getLoc(lineP,'t'),aspect:getLoc(lineP,'aspect'),color:getLoc(lineP,'color')},uPoint={a:getLoc(pointP,'a'),t:getLoc(pointP,'t'),aspect:getLoc(pointP,'aspect')};
function attr(p,b,name,n){gl.bindBuffer(gl.ARRAY_BUFFER,b);let l=gl.getAttribLocation(p,name);gl.enableVertexAttribArray(l);gl.vertexAttribPointer(l,n,gl.FLOAT,false,0,0)}
function draw(){if(failed)return;const w=earth.width,h=earth.height,d=Math.min(devicePixelRatio||1,1.5),aspect=w/h,angle=reduce?-1.45:((Date.now()%52359.877)*.00012-1.45),tilt=-.42;gl.clearColor(0,0,0,0);gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);gl.enable(gl.DEPTH_TEST);gl.depthFunc(gl.LEQUAL);gl.enable(gl.BLEND);gl.blendFunc(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA);
 gl.useProgram(sphereP);attr(sphereP,sp,'p',3);attr(sphereP,su,'uv',2);gl.uniform1f(uSphere.a,angle);gl.uniform1f(uSphere.t,tilt);gl.uniform1f(uSphere.aspect,aspect);gl.activeTexture(gl.TEXTURE0);gl.bindTexture(gl.TEXTURE_2D,tex);gl.uniform1i(uSphere.map,0);gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,ib);gl.drawElements(gl.TRIANGLES,sg.idx.length,gl.UNSIGNED_SHORT,0);
 gl.useProgram(lineP);attr(lineP,meshBuffer,'p',3);gl.uniform1f(uLine.a,angle);gl.uniform1f(uLine.t,tilt);gl.uniform1f(uLine.aspect,aspect);gl.uniform4f(uLine.color,.20,.72,.93,.2);gl.drawArrays(gl.LINES,0,meshCount);
 gl.useProgram(pointP);attr(pointP,pointBuffer,'p',3);attr(pointP,landBuffer,'land',1);attr(pointP,sizeBuffer,'size',1);gl.uniform1f(uPoint.a,angle);gl.uniform1f(uPoint.t,tilt);gl.uniform1f(uPoint.aspect,aspect);gl.drawArrays(gl.POINTS,0,N);
 attr(pointP,moduleBuffer,'p',3);attr(pointP,moduleLand,'land',1);attr(pointP,moduleSizes,'size',1);gl.drawArrays(gl.POINTS,0,modulePos.length);
 if(!reduce)requestAnimationFrame(draw)}
try{draw()}catch(e){stage.classList.add('error');stage.querySelector('.foot').textContent='GLOBE RENDERER ERROR · '+e.message;console.error(e)}
}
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


_demo_state = get_demo_status(demo_owner_id)
_visible_demo_sid = _demo_state.get("session_id")
_all_events = get_recent_event_records(1000)
if CLOUD_MODE:
    events = [row for row in _all_events
              if str(row[6]).upper() == "SIMULATION" and _visible_demo_sid is not None and row[8] == _visible_demo_sid]
    all_time_event_count = len(events)
else:
    events = [row for row in _all_events
              if str(row[6]).upper() != "SIMULATION" or (_visible_demo_sid is not None and row[8] == _visible_demo_sid)]
    all_time_event_count = get_event_count()
module_statuses = get_module_statuses()
features, ai_result, risk_result = analyze(events)
selected = st.query_params.get("module", "")
if selected not in MODULES:
    selected = ""
status = risk_result["status"]
event_data = event_rows(events)
last_update = datetime.now().astimezone().strftime("%H:%M:%S %Z")

st.markdown(f'''<div class="topline"><div class="cg-brand">CYBER GUARD</div>
<div class="cg-kicker">{'ISOLATED CLOUD DEMO · VISITOR DEVICES NOT MONITORED' if CLOUD_MODE else 'AI multi-threat early warning · local defensive monitoring'}</div></div>
<div class="status-strip"><div class="chip">SYSTEM RISK <b class="{risk_color(status)}">{escape(status)}</b></div>
<div class="chip">RISK SCORE <b>{risk_result["score"]}/100</b></div><div class="chip">RECORDED EVENTS <b>{all_time_event_count}</b></div>
<div class="chip">AI ANALYSIS <b class="{'amber' if ai_result['prediction'] == -1 else 'violet'}">{'UNUSUAL PATTERN' if ai_result['prediction'] == -1 else 'WITHIN BASELINE'}</b></div>
<div class="chip">MONITORING <b class="{'green' if is_system_monitoring() else 'muted'}">{'ACTIVE' if is_system_monitoring() else 'STOPPED'}</b></div><div class="chip">UPDATED <b>{escape(last_update)}</b></div></div>''', unsafe_allow_html=True)

if not selected:
    components.html(globe_markup(events, ai_result, module_statuses, risk_result), height=520, scrolling=False)
    st.caption("Every module is labeled on the globe. Use the module navigation below to open its details. The globe shows internal components, not attacker locations or external network activity.")


def render_live_file_activity(session_id, state, owner_id):
    activity = get_live_file_activity(session_id, owner_id)
    st.markdown('<div class="section-label">LIVE FILE ACTIVITY · WATCHER LINKED</div>', unsafe_allow_html=True)
    if not activity["available"]:
        st.info("The dedicated demo folder is no longer present. Its watched event history remains in the report.")
        return

    files = activity["files"]
    observed = activity["events"]
    changes = activity["content_changes"]
    folder = activity["folder"]
    st.caption(f"LIVE FILE EXPLORER · Actual isolated folder: {folder} · files and contents are read from this session folder only. Times are UTC.")
    ai = state.get("metrics", {}).get("ai")
    risk = state.get("metrics", {}).get("risk", {}).get("after")
    alerts = [event for event in observed if event["event"] == "SECURITY_ALERT"]
    summary = st.columns(4)
    summary[0].metric("Files present", len(files))
    summary[1].metric("Watcher events", len(observed))
    summary[2].metric("Session risk", f"{risk['score']}/100" if risk else "Analyzing")
    summary[3].metric("AI", ai["label"] if ai else "Waiting")
    if alerts:
        latest_alert = alerts[-1]
        st.error(f"WATCHER ALERT · {latest_alert['severity']} · {latest_alert['details']} · SIMULATION · {latest_alert['time']}")
    elif state.get("status") == "RUNNING":
        st.info("File activity is being monitored. The alert panel will update only if the real watcher records an alert.")

    st.markdown("#### Live file explorer")
    if files:
        file_cards = []
        labels = {
            "CREATED": ("created", "NEW FILE"),
            "MODIFIED": ("modified", "MODIFIED"),
            "RENAMED": ("renamed", "RENAMED"),
        }
        now = datetime.now().astimezone()
        for item in files:
            event_kind = item["last_event"]
            style, status_label = labels.get(event_kind, ("pending", "WAITING FOR WATCHER"))
            recent = False
            if item["event_time"]:
                try:
                    event_time = datetime.fromisoformat(str(item["event_time"]).replace("Z", "+00:00"))
                    recent = (now - event_time.astimezone()).total_seconds() < 2.2
                except (TypeError, ValueError):
                    pass
            freshness = " fresh" if recent else ""
            file_cards.append(
                f'<article class="demo-file-card {style}{freshness}">'
                f'<div class="demo-file-top"><span class="demo-file-type">{escape(item["type"])}</span>'
                f'<span class="demo-file-status">{status_label}</span></div>'
                f'<div class="demo-file-name">{escape(item["name"])}</div>'
                f'<div class="demo-file-meta">CREATED · {escape(item["created_at"])}</div>'
                f'<div class="demo-file-meta">MODIFIED · {escape(item["modified_at"])}</div>'
                f'<div class="demo-file-meta">{item["size_bytes"]:,} bytes · watcher · {escape(item["event_time"] or "pending")}</div>'
                f'</article>')
        st.markdown(
            """<style>
            .demo-file-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:9px;margin:.5rem 0 1rem}
            .demo-file-card{min-width:0;padding:11px 12px;border:1px solid rgba(97,167,201,.25);border-radius:10px;background:linear-gradient(145deg,rgba(9,27,42,.9),rgba(5,15,25,.93));transition:border-color .2s,background .2s,box-shadow .2s}
            .demo-file-card.created{border-color:rgba(74,231,170,.43)}.demo-file-card.modified{border-color:rgba(255,195,106,.45)}.demo-file-card.renamed{border-color:rgba(87,196,255,.46)}
            .demo-file-card.fresh{animation:demo-file-arrive .65s ease-out both}
            .demo-file-top{display:flex;justify-content:space-between;gap:8px;align-items:center;margin-bottom:7px}
            .demo-file-type{color:#8cb5cd;font-size:.62rem;letter-spacing:.12em}
            .demo-file-status{color:#91aabd;font-size:.59rem;letter-spacing:.09em}.created .demo-file-status{color:#70edb7}.modified .demo-file-status{color:#ffca7b}.renamed .demo-file-status{color:#79d9ff}
            .demo-file-name{overflow-wrap:anywhere;color:#e1f5ff;font-size:.79rem;font-weight:650;margin-bottom:7px}
            .demo-file-meta{overflow-wrap:anywhere;color:#829bad;font-size:.59rem;line-height:1.55}
            @keyframes demo-file-arrive{0%{box-shadow:0 0 20px rgba(83,230,255,.35);transform:translateY(4px)}100%{box-shadow:0 0 0 rgba(83,230,255,0);transform:translateY(0)}}
            @media(prefers-reduced-motion:reduce){.demo-file-card,.demo-file-card.fresh{animation:none;transition:none}}
            </style><div class="demo-file-grid">""" + "".join(file_cards) + "</div>",
            unsafe_allow_html=True)
        readable_files = [item for item in files if item["content"] is not None]
        active_name = next((change["after_name"] for change in reversed(changes)
                            if any(item["name"] == change["after_name"] for item in readable_files)), None)
        active_file = next((item for item in readable_files if item["name"] == active_name), None)
        if active_file:
            st.markdown(f"#### Current file · automatic preview · {escape(active_file['name'])}")
            st.code(active_file["content"] or "(empty text file)", language="text")
            st.caption(f"Read from disk · {active_file['size_bytes']} bytes · modified {active_file['modified_at']} UTC")
        if readable_files:
            with st.expander("Optional: inspect another file"):
                selected_name = st.selectbox("Choose a demo file", [item["name"] for item in readable_files],
                                             key=f"demo_file_preview_{session_id}")
                selected_file = next(item for item in readable_files if item["name"] == selected_name)
                st.code(selected_file["content"] or "(empty text file)", language="text")
                st.caption(f"Read from disk · {selected_file['size_bytes']} bytes · modified {selected_file['modified_at']} UTC")
    else:
        st.caption("Waiting for the first physical file to appear.")

    st.markdown("#### Live watcher timeline")
    if observed:
        timeline = []
        for event in reversed(observed[-24:]):
            title = event["event"].replace("_", " ")
            path_text = str(event["path"] or "")
            if " -> " in path_text:
                old_name, new_name = path_text.split(" -> ", 1)
                path_text = f"{Path(old_name).name} → {Path(new_name).name}"
            else:
                path_text = Path(path_text).name or "demo folder"
            timeline.append({"Time": event["time"], "Activity": title, "File": path_text,
                             "Severity": event["severity"], "Source": event["source"]})
        st.dataframe(pd.DataFrame(timeline), use_container_width=True, hide_index=True)
    elif state.get("status") == "RUNNING":
        st.caption("Waiting for file-system watcher events.")

    if changes:
        latest = changes[-1]
        st.markdown(f"#### Latest actual change · {escape(latest['operation'])} · {escape(latest['before_name'])} → {escape(latest['after_name'])}")
        before_col, after_col = st.columns(2)
        with before_col:
            st.caption("BEFORE")
            st.code(latest["before"] or "(empty)", language="text")
        with after_col:
            st.caption("AFTER")
            st.code(latest["after"] or "(empty)", language="text")
        st.caption(f"Observed demo file operation · {latest['time']} UTC")
        if len(changes) > 1:
            with st.expander(f"Optional: inspect earlier actual changes · {len(changes)} recorded"):
                options = list(reversed(changes[:-1][-24:]))
                labels = [f"{c['operation']} · {c['before_name']} → {c['after_name']} · {c['time']}" for c in options]
                selected_label = st.selectbox("Choose an earlier change", labels,
                                              key=f"demo_file_diff_{session_id}")
                change = options[labels.index(selected_label)]
                before_col, after_col = st.columns(2)
                with before_col:
                    st.caption("BEFORE")
                    st.code(change["before"] or "(empty)", language="text")
                with after_col:
                    st.caption("AFTER")
                    st.code(change["after"] or "(empty)", language="text")


@st.fragment(run_every="2s")
def render_live_demo_lab():
    st.markdown('<div class="section-label">CYBERGUARD LIVE DEMO LAB</div>', unsafe_allow_html=True)
    st.markdown('<div class="panel"><div class="panel-title">One-click monitored demonstration</div><div class="panel-note">Creates temporary harmless samples, observes them with the real file watcher, and runs the existing AI and risk engines. All samples are labeled SIMULATION.</div></div>', unsafe_allow_html=True)
    state = get_demo_status(demo_owner_id)
    history = get_demo_history(1, demo_owner_id) if not state.get("report") else []
    available_report = state.get("report") or (history[0]["report"] if history else None)
    action_cols = st.columns(3)
    with action_cols[0]:
        if st.button("▶ START LIVE DEMONSTRATION", type="primary", use_container_width=True,
                     disabled=state["status"] in {"RUNNING", "COMPLETE"}, key="live_demo_start"):
            result = start_demo(demo_owner_id, collect_host_snapshots=not CLOUD_MODE)
            if result.get("ok"):
                state = get_demo_status(demo_owner_id)
            else:
                st.warning(result["message"])
    with action_cols[1]:
        if st.button("■ STOP DEMONSTRATION", use_container_width=True,
                     disabled=state["status"] != "RUNNING", key="live_demo_stop"):
            stop_demo(timeout=0.2, owner_id=demo_owner_id)
            state = get_demo_status(demo_owner_id)
    with action_cols[2]:
        if st.button("↺ RESET DEMO", use_container_width=True,
                     disabled=state["status"] == "RUNNING", key="live_demo_reset"):
            try:
                reset_demo(demo_owner_id)
                state = get_demo_status(demo_owner_id)
                history = get_demo_history(1, demo_owner_id)
                available_report = history[0]["report"] if history else None
                current_report = None
            except Exception as exc:
                st.error(f"Reset could not finish: {exc}")
    if available_report:
        st.markdown('<a href="#final-demonstration-report" style="display:inline-block;margin:.25rem 0 .75rem;padding:.55rem .9rem;border:1px solid rgba(104,206,247,.35);border-radius:9px;color:#aeeeff;background:rgba(9,31,47,.7);text-decoration:none;font-weight:600">▾ VIEW FINAL REPORT</a>', unsafe_allow_html=True)

    current_report = state.get("report")
    if not current_report:
        current_report = available_report
    if state["status"] == "RUNNING":
        st.info(f"{state['stage']} · session {state.get('session_id')}")
        st.progress(max(0, min(int(state.get("progress", 0)), 100)), text=f"{state.get('progress', 0)}% complete")
    elif state["status"] in {"COMPLETE", "STOPPED", "ERROR"} or current_report:
        report_status = (current_report or {}).get("status", state["status"])
        report_session = (current_report or {}).get("session_id") or state.get("session_id")
        if report_status == "COMPLETE":
            st.success(f"Demonstration complete · session {report_session}")
        else:
            st.warning(f"Demonstration {str(report_status).lower()} · partial results are retained.")
        if current_report:
            metrics = current_report
            st.markdown("#### Final demonstration report")
            report_cols = st.columns(4)
            report_cols[0].metric("Detected events", metrics.get("watcher_events_detected", 0))
            report_cols[1].metric("Files created", metrics.get("files_created", 0))
            report_cols[2].metric("Risk after", f"{metrics.get('risk', {}).get('after', {}).get('score', '—')}/100")
            report_cols[3].metric("Alerts", len(metrics.get("alerts", [])))
            st.caption(f"Started: {metrics.get('started_at', '—')} · Completed: {metrics.get('completed_at', '—')} · Status: {metrics.get('status', state['status'])}")
            if metrics.get("ai"):
                ai = metrics["ai"]
                st.write(f"**AI:** {ai['label']} · prediction {ai['prediction']} · anomaly score {ai['anomaly_score']:.4f}")
                st.caption(f"{ai['explanation']} · Baseline: {ai['baseline_source']}")
            if metrics.get("risk"):
                risk = metrics["risk"]
                st.write(f"**Risk:** {risk['before']['score']}/100 → {risk['after']['score']}/100 · {risk['after']['status']}")
                st.caption("Contributing reasons: " + ("; ".join(risk["reasons"]) or "none recorded"))
            processes = metrics.get("process_snapshot", {})
            if processes.get("processes"):
                with st.expander(f"Actual process snapshot · {processes.get('visible_process_count', 0)} visible"):
                    st.dataframe(pd.DataFrame(processes["processes"]), use_container_width=True, hide_index=True)
            connections = metrics.get("network_snapshot", {})
            if connections.get("connections"):
                with st.expander(f"Actual socket metadata · {connections.get('connection_count', 0)} connections"):
                    st.dataframe(pd.DataFrame(connections["connections"]), use_container_width=True, hide_index=True)
            permissions = metrics.get("privacy_permissions", {})
            if permissions:
                with st.expander("Privacy permission check · settings only"):
                    st.json(permissions)
            comparison = metrics.get("normal_vs_unusual", {})
            if comparison:
                st.write(f"**Observed activity comparison:** ordinary phase {comparison.get('normal_watcher_events', 0)} events · burst phase {comparison.get('unusual_watcher_events', 0)} events. These are actual demo-session watcher rows.")
            behavior = metrics.get("behavior_analysis", {})
            if behavior:
                st.caption(f"Behavior rule: {behavior.get('status')} · {behavior.get('events_last_minute', 0)} events/min versus {behavior.get('prior_hour_baseline_per_minute', 0):.2f}/min prior-hour baseline. This is a demo-session signal.")
            st.write("**Modules demonstrated:** " + (", ".join(metrics.get("modules_demonstrated", [])) or "none verified"))
            if metrics.get("modules_not_verified"):
                st.caption("Not verified: " + ", ".join(metrics["modules_not_verified"]))
            if metrics.get("limitations"):
                with st.expander("Report notes and limitations"):
                    for note in metrics["limitations"]:
                        st.write("• " + note)
            if metrics.get("session_id"):
                rows = get_demo_event_records(metrics["session_id"], 1000)
                if rows:
                    st.dataframe(pd.DataFrame([{"Time": r[1], "Event": r[2], "Severity": r[4], "Details": r[5], "Source": r[6], "Demo session": r[8]} for r in rows]), use_container_width=True, hide_index=True)
                st.download_button("⬇ Download final report (CSV)", data=report_csv(metrics),
                    file_name=f"cyberguard-{metrics['session_id']}-report.csv", mime="text/csv",
                    key=f"download_demo_{metrics['session_id']}")
            if state["status"] == "COMPLETE":
                st.caption("Use Reset Demo to remove this session’s temporary samples. The report and detected event history remain saved.")
    else:
        st.caption("Ready. Press Start to run the stages automatically. Previous reports remain available after reset.")

    if state.get("timeline"):
        st.markdown("#### Demonstration stages")
        for item in state["timeline"]:
            marker = "✓" if item.get("state") == "complete" else "◉" if item.get("state") == "running" else "○"
            st.markdown(f"<div class='eventbox'><strong>{marker} {escape(item['stage'])}</strong> <span class='small-muted'>· {escape(item['time'])} · {escape(item['detail'])}</span></div>", unsafe_allow_html=True)

    if state.get("session_id") and state["status"] in {"RUNNING", "COMPLETE", "STOPPED", "ERROR"}:
        render_live_file_activity(state["session_id"], state, demo_owner_id)


render_live_demo_lab()

with st.expander("MONITORING CONTROLS · READ-ONLY", expanded=False):
    if CLOUD_MODE:
        st.info("Hosted mode protects visitor privacy: these controls are disabled. The live demonstration watches only that visitor’s isolated sample folder; it does not inspect visitor devices.")
    else:
        default_folder = str(DEMO_ROOT)
        folder_text = st.text_input("Existing folder to monitor recursively", value=default_folder,
                                    key="monitor_folder_path", help="CyberGuard reads file event metadata only; it does not read file contents.")
        st.caption("File events and process/socket metadata stay in the local SQLite database. Monitoring never captures keystrokes or network message contents.")
        control_cols = st.columns(2)
        with control_cols[0]:
            if st.button("▶ Start local monitoring", type="primary", use_container_width=True, key="start_local_monitoring"):
                try:
                    start_monitor(Path(folder_text).expanduser())
                    start_system_monitor()
                    st.success("File, process, network metadata, and aggregate behavior monitors started.")
                except Exception as exc:
                    stop_monitor()
                    stop_system_monitor()
                    st.error(f"Monitoring could not start: {exc}")
        with control_cols[1]:
            if st.button("■ Stop local monitoring", use_container_width=True, key="stop_local_monitoring"):
                stop_monitor()
                stop_system_monitor()
                st.info("Local background monitoring stopped.")
        active_file_monitor = get_active_monitor()
        st.caption(f"File watcher: {'watching ' + str(active_file_monitor.folder) if active_file_monitor else 'stopped'} · System samplers: {'running' if is_system_monitoring() else 'stopped'}")

# Refresh module state after a start/stop action before rendering cards and detail.
module_statuses = get_module_statuses()

selected = st.query_params.get("module", "")
if selected not in MODULES:
    selected = ""
if selected:
    if st.button("← Back to globe", key="back_globe"):
        st.query_params.clear()
        st.rerun()
    st.markdown(f'<div class="section-label">MODULE DETAIL · {escape(selected)}</div>', unsafe_allow_html=True)
    state, color = module_state(selected, events, ai_result, module_statuses, risk_result)
    st.markdown(f'<div class="panel"><div class="panel-title">{escape(selected)}</div><div class="panel-note"><span class="{color}">● {escape(state)}</span></div></div>', unsafe_allow_html=True)
    if selected == "File Protection":
        active_file_monitor = get_active_monitor()
        watched = str(active_file_monitor.folder) if active_file_monitor else "not running"
        st.write(f"Read-only file metadata monitoring · watcher: {watched}. File contents are not opened or inspected.")
        cutoff = datetime.now().astimezone().timestamp() - 3600
        has_alert = any(e[2] == "SECURITY_ALERT" and _event_epoch(e[1]) >= cutoff for e in events)
        file_icons = "".join('<span class="file-icon"></span>' for _ in range(16))
        st.markdown(f'<div class="file-scan {"alert" if has_alert else ""}" aria-label="Decorative file activity scan visualization">{file_icons}</div><div class="small-muted">VISUAL SCAN LAYER · recorded file-event feed is shown below</div>', unsafe_allow_html=True)
        file_events = [e for e in event_data if e["Module"] == "File Protection"]
        if CLOUD_MODE:
            st.info("Use Live Demo Lab for the per-visitor isolated simulation. Shared folder demos are disabled in hosted mode.")
        elif st.button("Run safe file activity demo", type="primary", key="detail_sim"):
            with st.status("Running the harmless file demo in the designated test folder…", expanded=True) as progress:
                try:
                    demo_result = simulate_file_activity()
                    progress.update(label="Safe demo finished", state="complete", expanded=False)
                    st.session_state["last_demo"] = datetime.now().isoformat(timespec="seconds")
                    st.session_state["demo_message"] = demo_result["message"]
                except Exception as exc:
                    progress.update(label="Safe demo failed", state="error", expanded=True)
                    st.error(f"Simulation error: {exc}")
                st.rerun()
        if st.session_state.get("demo_message"):
            st.info("DEMO · " + st.session_state["demo_message"])
        st.markdown("#### Recent file events")
        if file_events:
            st.dataframe(pd.DataFrame([{k: row[k] for k in ("Time", "Event", "Severity", "Details", "File", "Source")} for row in file_events[:20]]), use_container_width=True, hide_index=True)
            with st.expander("Inspect full recorded paths"):
                st.dataframe(pd.DataFrame([{ "Time": row["Time"], "Full path": row["Full path"]} for row in file_events[:20]]), use_container_width=True, hide_index=True)
        else:
            st.caption("No file activity recorded yet. Use Monitoring Controls above to select an existing folder and start the watcher.")
    elif selected == "AI Analysis":
        st.markdown(f'<div class="status-strip"><div class="chip">PREDICTION <b class="violet">{"UNUSUAL PATTERN (-1)" if ai_result["prediction"] == -1 else "WITHIN BASELINE (1)"}</b></div><div class="chip">ANOMALY SCORE <b>{ai_result["anomaly_score"]:.4f}</b></div></div>', unsafe_allow_html=True)
        heights = [18, 28, 40, 22, 52, 31, 44, 25, 58, 32, 46, 20, 38, 27, 49, 24]
        bars = "".join(f'<i style="--h:{h}px;--d:{i * .07:.2f}s"></i>' for i, h in enumerate(heights))
        st.markdown(f'<div class="ai-wave {"unusual" if ai_result["prediction"] == -1 else ""}" aria-label="Animated visualization of the current AI result">{bars}</div>', unsafe_allow_html=True)
        st.write("Local Isolation Forest result for the recent five-minute aggregate event window. An unusual pattern is an indicator for review, not proof of malware.")
        st.info(ai_result["explanation"])
        st.caption(f"Training baseline: {ai_result['baseline_source']}")
        st.json({"events": features[0], "modified": features[1], "deleted": features[2], "renamed": features[3], "created": features[4], "security_alerts": features[5], "high_risk": features[6], "events_per_minute": features[7], "window": "last five minutes", "prediction": ai_result["prediction"], "anomaly_score": ai_result["anomaly_score"]})
    elif selected == "Behavior Monitor":
        st.write("This monitor measures aggregate file activity frequency only. It never captures keystrokes, passwords, or private input.")
        behavior_status = module_statuses.get("Behavior Monitor", {})
        if behavior_status:
            st.info(behavior_status["details"])
        else:
            st.caption("Start local monitoring to compare recent activity with the prior-hour rate.")
        st.markdown("<div class='panel'><div class='panel-title'>Recent aggregate feature trace</div><div class='panel-note'>Last five minutes · no keyboard data</div></div>", unsafe_allow_html=True)
        st.bar_chart(pd.DataFrame({"Feature value": features}, index=["Events", "Modified", "Deleted", "Renamed", "Created", "Alerts", "High risk", "Rate/min"]))
    elif selected == "Privacy Monitor":
        st.markdown('<div class="privacy-shield" aria-hidden="true">◇</div>', unsafe_allow_html=True)
        st.write("Read-only Windows privacy permission settings. This does not test current device use, activate a camera or microphone, or record media.")
        if CLOUD_MODE:
            st.info("Permission checks are disabled in hosted mode; visitor devices are not inspected.")
        elif st.button("Check camera and microphone permissions", key="check_privacy_permissions"):
            try:
                st.session_state["privacy_result"] = check_privacy_permissions()
            except Exception as exc:
                st.error(f"Privacy permission check failed: {exc}")
        privacy_result = st.session_state.get("privacy_result")
        if privacy_result:
            st.json(privacy_result)
        privacy_history = get_monitoring_history(10, "Privacy Monitor")
        if privacy_history:
            st.markdown("#### Saved permission-check history")
            st.dataframe(pd.DataFrame([{"Time": r[1], "Action": r[3], "Result": r[4]} for r in privacy_history]), use_container_width=True, hide_index=True)
        st.caption(module_statuses.get("Privacy Monitor", {}).get("details", "No permission check has been run yet."))
    elif selected in ("Process Monitor", "Network Monitor"):
        if CLOUD_MODE:
            st.info("This monitor is disabled in hosted mode. CyberGuard does not inspect visitor devices or network connections.")
        elif selected == "Process Monitor":
            snapshot = process_snapshot()
            st.write("Read-only process listing. CyberGuard will not stop processes or change system settings.")
            st.info(snapshot["reason"])
            if snapshot["available"]:
                st.dataframe(pd.DataFrame(snapshot["processes"]), use_container_width=True, hide_index=True)
            if not is_system_monitoring():
                st.caption("One-time snapshot shown. Start local monitoring to sample resource use and record repeated high-use indicators.")
        else:
            snapshot = network_snapshot()
            st.write("Read-only socket metadata; no packet capture, message inspection, or content collection.")
            st.info(snapshot["reason"])
            if snapshot["available"]:
                st.dataframe(pd.DataFrame(snapshot["connections"]), use_container_width=True, hide_index=True)
            if not is_system_monitoring():
                st.caption("One-time snapshot shown. Start local monitoring to compare connection counts over time.")
    st.markdown("#### Latest related records")
    related = [row for row in event_data if row["Module"] == selected]
    if related:
        st.dataframe(pd.DataFrame([{k: row[k] for k in ("Time", "Event", "Severity", "Details", "File", "Source")} for row in related[:12]]), use_container_width=True, hide_index=True)
    else:
        st.caption("No related database events.")
    st.stop()

action_cols = st.columns(3)
with action_cols[0]:
    if st.button("↻  Run readiness scan", use_container_width=True, type="primary"):
        with st.status("Checking configured modules and current recorded data…", expanded=True) as scan:
            findings = []
            for name in MODULES:
                state, _ = module_state(name, events, ai_result, module_statuses, risk_result)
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
    st.markdown(f'<div class="panel"><div class="panel-label">RECORDED EVENTS</div><div class="panel-value">{all_time_event_count}</div><div class="panel-note">Persistent local database total</div></div>', unsafe_allow_html=True)
with overview[3]:
    alerts = [e for e in events if e[2] == "SECURITY_ALERT" and _event_epoch(e[1]) >= datetime.now().astimezone().timestamp() - 3600]
    live_alerts = [e for e in alerts if len(e) > 6 and str(e[6]).upper() == "LIVE"]
    demo_alerts = [e for e in alerts if len(e) > 6 and str(e[6]).upper() == "SIMULATION"]
    alert_text = "Recent live security alert" if live_alerts else "Demo alert recorded" if demo_alerts else "No recent alert"
    shown_alerts = live_alerts or demo_alerts
    alert_note = (str(shown_alerts[0][5]) + (" · SIMULATION" if demo_alerts and not live_alerts else "")) if shown_alerts else "No alert recorded in the last hour"
    st.markdown(f'<div class="panel"><div class="panel-label">ALERT STATE</div><div class="panel-value {"red" if live_alerts else "amber" if demo_alerts else "green"}">{alert_text}</div><div class="panel-note">{escape(alert_note)}</div></div>', unsafe_allow_html=True)

if "scan_summary" in st.session_state:
    checked = len(st.session_state["scan_summary"])
    available = sum(bool(module_statuses.get(name, {}).get("available")) or name == "AI Analysis" for name, _ in st.session_state["scan_summary"])
    st.info(f"Readiness check complete · {checked} modules reviewed · {available} with available backend data. It reads current capabilities and records; it does not start monitors.")

st.markdown('<div class="section-label">LATEST RECORDED SECURITY EVENTS</div>', unsafe_allow_html=True)
if event_data:
    for row in event_data[:5]:
        sev = row["Severity"].upper()
        tint = "red" if sev in ("HIGH", "CRITICAL") else "amber" if sev == "MEDIUM" else "green"
        st.markdown(f'<div class="eventbox"><span class="timeline-dot {tint}"></span><strong>{escape(row["Event"])}</strong> <span class="small-muted">· {escape(row["Module"])} · {escape(row["Time"])}</span><br><span class="small-muted">{escape(row["Details"])} · {escape(sev)} · {escape(row["Source"])}</span></div>', unsafe_allow_html=True)
    with st.expander("View event table"):
        st.dataframe(pd.DataFrame([{k: row[k] for k in ("Time", "Event", "Module", "Severity", "Details", "File", "Source")} for row in event_data]), use_container_width=True, hide_index=True)
else:
        st.markdown('<div class="panel"><div class="panel-title">No events recorded</div><div class="panel-note">Start local monitoring above, or run the safe file exercise from File Protection.</div></div>', unsafe_allow_html=True)

with st.expander("LEARNING MODE · HOW A RESULT IS PRODUCED"):
    st.markdown("**Activity observed → Feature extraction → AI analysis → Risk assessment → Alert or normal result**")
    st.write(f"**Observed:** {len(events)} recent database rows were read ({all_time_event_count} total). New records are labeled LIVE or SIMULATION; migrated old rows remain HISTORICAL because their source cannot be recovered. The dashboard AI and risk cards exclude SIMULATION rows; each Live Demo report scores its own session separately.")
    st.write(f"**Features:** total {features[0]}, modified {features[1]}, deleted {features[2]}, renamed {features[3]}, created {features[4]}, alerts {features[5]}, high-risk {features[6]}, events/min {features[7]}.")
    st.write(f"**AI:** local Isolation Forest returned prediction {ai_result['prediction']} and score {ai_result['anomaly_score']:.4f} against {ai_result['baseline_source']}. {ai_result['explanation']}. An unusual pattern is not a malware verdict.")
    st.write(f"**Risk:** the rule engine returned {risk_result['status']} at {risk_result['score']}/100 from the last-hour signals. Reasons: {'; '.join(risk_result['reasons']) if risk_result['reasons'] else 'no current risk signals'}.")
    st.write("**Alert:** simulation records are labeled SIMULATION. Permission status does not prove device use, and an AI anomaly is not proof of an attack.")

st.markdown('<div class="section-label">MODULE NAVIGATION</div>', unsafe_allow_html=True)
nav_cols = st.columns(6)
for col, name in zip(nav_cols, MODULES):
    with col:
        state, _ = module_state(name, events, ai_result, module_statuses, risk_result)
        if st.button(name, key=f"bottom_{name}", use_container_width=True, help=state):
            st.query_params["module"] = name
            st.rerun()

